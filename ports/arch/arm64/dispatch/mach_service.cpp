// SPDX-License-Identifier: GPL-3.0-or-later
#include <atomic>

#include "mach_service.h"
#include "mach_query.h"
#include "api/platform_clock.h"
#include "arch/arm64/contract/guest_memory_provider.h"

#include "display_kernel_adapter.h"

#include "ipc.h"
#include "trap.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace cider::unrosetta2::mach {
namespace {

constexpr uint64_t kKernSuccess = 0;
constexpr uint64_t kKernInvalidAddress = 1;
constexpr uint64_t kKernProtectionFailure = 2;
constexpr uint64_t kKernNoSpace = 3;
constexpr uint64_t kKernInvalidArgument = 4;
constexpr uint64_t kKernNotSupported = 46;

constexpr int kTrapVmAllocate = 10;
constexpr int kTrapVmDeallocate = 12;
constexpr int kTrapVmProtect = 14;
constexpr int kTrapVmMap = 15;
constexpr int kTrapPortAllocate = 16;
constexpr int kTrapPortDeallocate = 18;
constexpr int kTrapPortModRefs = 19;
constexpr int kTrapPortMoveMember = 20;
constexpr int kTrapPortInsertRight = 21;
constexpr int kTrapPortInsertMember = 22;
constexpr int kTrapPortExtractMember = 23;
constexpr int kTrapPortConstruct = 24;
constexpr int kTrapPortDestruct = 25;
constexpr int kTrapMachReplyPort = 26;
constexpr int kTrapThreadSelf = 27;
constexpr int kTrapTaskSelf = 28;
constexpr int kTrapHostSelf = 29;
constexpr int kTrapMachMsg = 31;
constexpr int kTrapMachMsgOverwrite = 32;
constexpr int kTrapPortGuard = 41;
constexpr int kTrapMachGenerateActivityId = 43;
constexpr int kTrapPortUnguard = 42;
constexpr int kTrapThreadGetSpecialReplyPort = 50;
constexpr int kTrapMachMsg2 = 47;
constexpr int kTrapMachTimebaseInfo = 89;
constexpr int kTrapIokitUserClient = 100;
constexpr int kTrapSemaphoreSignal = 33;
constexpr int kTrapSemaphoreSignalAll = 34;
constexpr int kTrapSemaphoreWait = 36;
constexpr int kTrapSemaphoreWaitSignal = 37;

uint32_t allocate_reply_port(State& state) {
  if (state.allocate_port) {
    if (const uint32_t port = state.allocate_port()) return port;
  }
  // Never invent a bare port name: the guest receives on it, so the receive
  // right has to exist in this task's IPC space.
  return idroid::ipc::port_allocate(1);
}

uint32_t allocate_special_reply_port() {
  // XNU thread_get_special_reply_port allocates IOT_SPECIAL_REPLY_PORT with
  // IP_INIT_MAKE_SEND_RIGHT: the returned name holds both the receive and a
  // send right (MPO_INSERT_SEND_RIGHT). libdispatch's
  // thread_destruct_special_reply_port(RECEIVE_ONLY) destroys only the
  // receive right, leaving the send right as a dead name that a following
  // mach_port_deallocate drops cleanly.
  uint32_t options = 0x10u;  // MPO_INSERT_SEND_RIGHT
  int kr = 0;
  const uint32_t port = idroid::ipc::port_construct(
      reinterpret_cast<uint64_t>(&options), 0, &kr);
  return kr == 0 ? port : 0;
}

void store_le32(uint8_t* out, uint32_t value) {
  out[0] = static_cast<uint8_t>(value);
  out[1] = static_cast<uint8_t>(value >> 8);
  out[2] = static_cast<uint8_t>(value >> 16);
  out[3] = static_cast<uint8_t>(value >> 24);
}

bool task_matches(const State& state, const uint64_t* args) {
  return args[0] == static_cast<uint64_t>(state.task_port);
}

bool put_u32(Guest& guest, uint64_t address, uint32_t value) {
  auto* out = guest.translate(address, sizeof value, Write);
  if (!out) return false;
  std::memcpy(out, &value, sizeof value);
  return true;
}

uint64_t forward_message(Guest& guest, const State& state, int trap, const uint64_t* input) {
  // Marshal only the scalar trap ABI here. The shared IPC implementation owns
  // the Mach protocol, rights, queues and MIG dispatch. All message pointers
  // remain guest VAs; the scoped memory provider validates and snapshots them.
  contract::ArmGuestMemoryProvider memory(guest);
  api::VmError error{};
  idroid::ipc::MsgArgs msg{};
  msg.buf = input[0];
  uint64_t receive_addr = msg.buf;
  uint64_t receive_size = 0;
  bool vector_mode = false;
  if (trap == kTrapMachMsg2) {
    msg.options = input[1];
    msg.bits = static_cast<uint32_t>(input[2]);
    msg.send_size = static_cast<uint32_t>(input[2] >> 32);
    msg.remote = static_cast<uint32_t>(input[3]);
    msg.local = static_cast<uint32_t>(input[3] >> 32);
    msg.voucher = static_cast<uint32_t>(input[4]);
    msg.id = static_cast<uint32_t>(input[4] >> 32);
    msg.rcv_name = static_cast<uint32_t>(input[5] >> 32);
    receive_size = input[6];
    msg.timeout_ms = input[7];
    constexpr uint64_t kMessageVector = 0x100000000ull;
    if (msg.options & kMessageVector) {
      // Public Mach LP64 data vector ABI: two u64 VAs and two u32 sizes.
      // Support only a single ordinary data vector. Auxiliary data, special
      // option/priority policies and other vector layouts remain unsupported.
      constexpr uint64_t kSendMqCall = 0x400000000ull;  // CFI marker, no transport semantics
      constexpr uint64_t kSendAny = 0x800000000ull;
      constexpr uint64_t kOrdinaryOptions =
          kMessageVector | kSendMqCall | kSendAny | 0xffffffffull;
      constexpr uint64_t kRcvInvalidArguments = 0x10004013ull;
      const uint32_t send_count = msg.send_size;
      const uint32_t recv_count = static_cast<uint32_t>(receive_size);
      const bool sends = (msg.options & 1) != 0;
      const bool receives = (msg.options & 2) != 0;
      // A sends-only mach_msg2 vector call need not provide a meaningful
      // receive vector count or size; validate those fields only when a
      // receive phase is actually requested (XNU's mach_msg2_trap path).
      if ((msg.options & ~kOrdinaryOptions) || send_count > 2 ||
          (receives && ((receive_size >> 32) != 0 || recv_count > 2)))
        return kKernNotSupported;
      if (sends && (send_count < 1 || send_count > 2)) return idroid::ipc::MACH_SEND_MSG_TOO_SMALL;
      if (receives && (recv_count < 1 || recv_count > 2)) return kRcvInvalidArguments;
      if (!sends && !receives) return kKernSuccess;
      const uint32_t vector_count = receives ? std::max(send_count, recv_count) : send_count;
      uint64_t vectors[6]{};  // up to two 24-byte mach_msg_vector_t entries
      if (memory.copy_in(vectors, input[0], vector_count * sizeof(uint64_t) * 3, error)
          != api::VmStatus::ok)
        return sends ? static_cast<uint64_t>(idroid::ipc::MACH_SEND_INVALID_DATA)
                     : kRcvInvalidArguments;
      msg.buf = vectors[0];
      receive_addr = vectors[1] ? vectors[1] : vectors[0];
      msg.send_size = sends ? static_cast<uint32_t>(vectors[2]) : 0;
      receive_size = receives ? static_cast<uint32_t>(vectors[2] >> 32) : 0;
      if (vector_count > 1) {
        // The second vector carries auxiliary (voucher) data. XNU writes an
        // empty 8-byte aux header on receive. The translated IPC copyout path
        // does not implement that separate aux buffer, so zero it here and
        // keep msg.aux unset (no voucher is attached by this runtime).
        const uint64_t aux_rcv = vectors[4] ? vectors[4] : vectors[3];
        if (receives && aux_rcv &&
            static_cast<uint32_t>(vectors[5] >> 32) >= 8) {
          static constexpr uint8_t kEmptyAux[8] = {};
          if (memory.copy_out(aux_rcv, kEmptyAux, sizeof kEmptyAux, error)
              != api::VmStatus::ok) return 0x10004008ull;  // MACH_RCV_INVALID_DATA
        }
      }
      if (sends && !msg.buf) return idroid::ipc::MACH_SEND_INVALID_DATA;
      if (sends && (msg.send_size < 24 || (msg.send_size & 3)))
        return idroid::ipc::MACH_SEND_MSG_TOO_SMALL;
      if (receives && receive_size && !receive_addr) return kRcvInvalidArguments;
      vector_mode = true;
      msg.options &= ~kMessageVector;  // normalized to ordinary scalar IPC phases
    }
  } else {
    msg.options = static_cast<uint32_t>(input[1]);
    msg.send_size = static_cast<uint32_t>(input[2]);
    receive_size = input[3];
    msg.rcv_name = static_cast<uint32_t>(input[4]);
    msg.timeout_ms = static_cast<uint32_t>(input[5]);
    if (trap == kTrapMachMsgOverwrite && input[7]) receive_addr = input[7];
  }
  if (msg.send_size > (8u << 20) || receive_size > (8u << 20)) return kKernInvalidArgument;
  msg.rcv_size = static_cast<uint32_t>(receive_size);

  if ((msg.options & 1) && msg.send_size &&
      memory.accessible(msg.buf, msg.send_size, api::MemoryProtection::read, error)
          != api::VmStatus::ok) return kKernInvalidAddress;
  if ((msg.options & 2) && msg.rcv_size &&
      memory.accessible(receive_addr, msg.rcv_size, api::MemoryProtection::write, error)
          != api::VmStatus::ok) return kKernInvalidAddress;

  if (vector_mode && (msg.options & 1)) {
    // mach_msg2 supplies the descriptor count separately from the inline
    // body. Only a consistent ordinary message is passed to shared IPC.
    uint32_t descriptor_count = 0;
    if (msg.bits & 0x80000000u) {
      if (msg.send_size < 28) return idroid::ipc::MACH_SEND_MSG_TOO_SMALL;
      if (memory.copy_in(&descriptor_count, msg.buf + 24, 4, error) != api::VmStatus::ok)
        return idroid::ipc::MACH_SEND_INVALID_DATA;
    }
    if (descriptor_count != static_cast<uint32_t>(input[5]))
      return idroid::ipc::MACH_SEND_INVALID_HEADER;
  }

  uint32_t header[6]{};
  if ((msg.options & 1) && msg.send_size >= sizeof header) {
    if (memory.copy_in(header, msg.buf, sizeof header, error) != api::VmStatus::ok)
      return kKernInvalidAddress;
    if (trap != kTrapMachMsg2) {
      msg.bits = header[0];
      msg.remote = header[2];
      msg.local = header[3];
      msg.voucher = header[4];
      msg.id = header[5];
    }
    if (std::getenv("UNROSETTA2_TRACE_SYSCALLS"))
      std::fprintf(stderr, "unrosetta2: mach_msg trap=%d bits=%#x size=%u remote=%#x local=%#x voucher=%#x id=%u\n",
                   trap, msg.bits, msg.send_size, msg.remote, msg.local, msg.voucher, msg.id);
  }
  uint32_t reclaim_max_len = 0;
  const bool reclaim_request = trap == kTrapMachMsg2 && (msg.options & 3) == 3 &&
                               msg.id == 4822 && msg.send_size >= 40 && msg.rcv_size >= 52;
  if (reclaim_request &&
      memory.copy_in(&reclaim_max_len, msg.buf + 36, sizeof reclaim_max_len, error)
          != api::VmStatus::ok) return kKernInvalidAddress;

  ucontext_t host{};
  idroid::trap::Ctx context{&host, guest.thread};
  uint64_t result;
  {
    const api::ScopedGuestMemoryProvider memory_scope(memory);
    const api::mig::ScopedHostInfoProvider query_scope(mach_query::host_info_provider(state.guest_slice));
    if ((msg.options & 2) && receive_addr != msg.buf) {
      // The overwrite ABI sends from one buffer and receives into another.
      // Do each requested phase once, matching shared Mach message semantics.
      if (msg.options & 1) {
        auto send = msg;
        send.options &= ~2ull;
        if (uint64_t rc = idroid::ipc::mach_msg(context, send)) return rc;
      }
      msg.options &= ~1ull;
      msg.buf = receive_addr;
    }
    result = idroid::ipc::mach_msg(context, msg);
  }

  // Preserve the existing deferred-reclamation compatibility mapping. The
  // reply lives in guest memory, so never retain a host backing pointer across
  // an allocation. This is independent of ordinary IPC OOL ownership.
  if (result == 0 && reclaim_request && reclaim_max_len <= ((128u << 20) - 128) / 16) {
    uint8_t fields[12]{};
    if (memory.copy_in(fields, receive_addr + 32, sizeof fields, error) != api::VmStatus::ok)
      return kKernInvalidAddress;
    int32_t retcode = 0;
    uint64_t raddr = 0;
    std::memcpy(&retcode, fields, sizeof retcode);
    std::memcpy(&raddr, fields + 4, sizeof raddr);
    if (retcode == 0 && raddr != 0) {
      const uint64_t bytes =
          ((128 + uint64_t(reclaim_max_len) * 16 + kPageSize - 1) / kPageSize) * kPageSize;
      const uint64_t base = raddr & ~(kPageSize - 1);
      const uint64_t offset = raddr - base;
      const uint64_t total = offset + bytes;
      uint64_t actual = 0;
      if (total >= bytes && base >= (uint64_t{1} << 32) &&
          guest.map_anonymous(base, total, Read | Write, true, &actual) != 0) {
        if (guest.map_anonymous(0, total, Read | Write, false, &actual) == 0) {
          const uint64_t moved = actual + offset;
          if (memory.copy_out(receive_addr + 36, &moved, sizeof moved, error)
                  != api::VmStatus::ok) {
            guest.deallocate(actual, total);
            return kKernInvalidAddress;
          }
        }
      }
    }
  }
  return result;
}

}  // namespace

uint64_t iokit_user_client_trap(Guest& guest, const uint64_t* args) {
  // iokit_user_client_trap(connect, index, p1..p6). While a translated Guest
  // provider is active the native kernel refuses every IOSurfaceRoot method
  // and trap (kernel/iosurface.cpp's current_guest_access guard), and
  // iokit::user_client_trap refuses translated execution wholesale, so the
  // display adapter's translated surface store is the only real owner of
  // this ABI. It verifies, under g_mu, that the connection is a live
  // IOSurfaceRoot user client of the current task, and answers only the
  // selectors the iOS 27 evidence uses; everything else is an honest refusal
  // that never touches native iokit state. The seed output of lock/unlock
  // stays a guest pointer the store resolves through the current provider.
  if (!args || args[0] > 0xffffffffull || args[1] > 0xffffffffull) return kKernInvalidArgument;
  ucontext_t host{};
  idroid::trap::Ctx context{&host, guest.thread};
  return idroid::mig::cider_display_iosurface_trap(context, static_cast<uint32_t>(args[0]),
                                                   static_cast<uint32_t>(args[1]), args + 2);
}

uint64_t dispatch(Guest& guest, State& state, int trap, const uint64_t* args) {
  switch (trap) {
    case kTrapVmAllocate: {
      if (!task_matches(state, args)) return kKernInvalidArgument;
      const int rc = guest.allocate(args[1], args[2], 0, static_cast<uint32_t>(args[3]),
                                    Read | Write);
      return rc == 0 ? kKernSuccess : kKernNoSpace;
    }
    case kTrapVmDeallocate:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return guest.deallocate(args[1], args[2]) == 0 ? kKernSuccess : kKernInvalidAddress;
    case kTrapVmProtect: {
      if (!task_matches(state, args)) return kKernInvalidArgument;
      // VM_PROT_COPY (0x10) is a copy-on-write hint, not a guest permission.
      const uint32_t protection = static_cast<uint32_t>(args[4]) & 7u;
      const int rc = guest.protect(args[1], args[2], protection, args[3] != 0);
      return rc == 0 ? kKernSuccess : kKernProtectionFailure;
    }
    case kTrapVmMap: {
      if (!task_matches(state, args)) return kKernInvalidArgument;
      const uint32_t protection = static_cast<uint32_t>(args[5]) & 7u;
      const int rc = guest.allocate(args[1], args[2], args[3], static_cast<uint32_t>(args[4]),
                                    protection);
      return rc == 0 ? kKernSuccess : kKernNoSpace;
    }
    case kTrapPortAllocate: {
      uint32_t name = 0;
      const int kr = idroid::ipc::port_allocate_task(
          static_cast<uint32_t>(args[0]), static_cast<uint32_t>(args[1]), &name);
      if (kr != 0) return static_cast<uint64_t>(kr);
      return put_u32(guest, args[2], name) ? kKernSuccess : kKernInvalidAddress;
    }
    case kTrapPortDeallocate:
      return static_cast<uint64_t>(idroid::ipc::port_deallocate_task(
          static_cast<uint32_t>(args[0]), static_cast<uint32_t>(args[1])));
    case kTrapPortModRefs:
      return static_cast<uint64_t>(idroid::ipc::port_mod_refs_task(
          static_cast<uint32_t>(args[0]), static_cast<uint32_t>(args[1]),
          static_cast<uint32_t>(args[2]), static_cast<int32_t>(args[3])));
    case kTrapPortInsertRight:
      return static_cast<uint64_t>(idroid::ipc::port_insert_right_task(
          static_cast<uint32_t>(args[0]), static_cast<uint32_t>(args[1]),
          static_cast<uint32_t>(args[2]), static_cast<uint32_t>(args[3])));
    case kTrapPortMoveMember:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(idroid::ipc::port_move_member(
          static_cast<uint32_t>(args[1]), static_cast<uint32_t>(args[2])));
    case kTrapPortInsertMember:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(idroid::ipc::port_insert_member(
          static_cast<uint32_t>(args[1]), static_cast<uint32_t>(args[2])));
    case kTrapPortExtractMember:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(idroid::ipc::port_extract_member(
          static_cast<uint32_t>(args[1]), static_cast<uint32_t>(args[2])));
    case kTrapPortConstruct: {
      if (!task_matches(state, args)) return kKernInvalidArgument;
      uint64_t options = 0;
      if (args[1] != 0) {
        auto* src = guest.translate(args[1], 8, Read);
        if (!src) return kKernInvalidAddress;
        options = reinterpret_cast<uint64_t>(src);
      }
      int kr = 0;
      const uint32_t name = idroid::ipc::port_construct(options, args[2], &kr);
      if (kr != 0) return static_cast<uint64_t>(kr);
      return put_u32(guest, args[3], name) ? kKernSuccess : kKernInvalidAddress;
    }
    case kTrapPortDestruct: {
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(idroid::ipc::port_destruct(
          static_cast<uint32_t>(args[1]), static_cast<int32_t>(args[2]), args[3]));
    }
    case kTrapMachReplyPort:
      return allocate_reply_port(state);
    case kTrapThreadGetSpecialReplyPort:
      return allocate_special_reply_port();
    case kTrapThreadSelf:
      return state.thread_port;
    case kTrapTaskSelf:
      return state.task_port;
    case kTrapHostSelf:
      return state.host_port;
    case kTrapMachMsg:
    case kTrapMachMsgOverwrite:
    case kTrapMachMsg2:
      return forward_message(guest, state, trap, args);
    case kTrapPortGuard:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(
          idroid::ipc::port_set_context(static_cast<uint32_t>(args[1]), args[2]));
    case kTrapPortUnguard:
      if (!task_matches(state, args)) return kKernInvalidArgument;
      return static_cast<uint64_t>(
          idroid::ipc::port_set_context(static_cast<uint32_t>(args[1]), 0));
    case kTrapMachGenerateActivityId: {
      auto* out = guest.translate(args[2], 8, Write);
      if (!out) return kKernInvalidAddress;
      static std::atomic<uint64_t> next{1};
      const uint64_t id = next.fetch_add(args[1] ? args[1] : 1);
      std::memcpy(out, &id, sizeof id);
      return kKernSuccess;
    }
    case kTrapSemaphoreSignal:
      return idroid::ipc::semaphore_signal(static_cast<uint32_t>(args[0]), false);
    case kTrapSemaphoreSignalAll:
      return idroid::ipc::semaphore_signal(static_cast<uint32_t>(args[0]), true);
    case kTrapSemaphoreWait:
      return idroid::ipc::semaphore_wait(static_cast<uint32_t>(args[0]), -1);
    case kTrapMachTimebaseInfo: {
      uint8_t* info = guest.translate(args[0], 8, Write);
      if (!info) return kKernInvalidAddress;
      constexpr auto profile = api::kArm64Clock;
      static_assert(profile.valid());
      store_le32(info, profile.numer);
      store_le32(info + 4, profile.denom);
      return kKernSuccess;
    }
    case kTrapIokitUserClient:
      // iokit_user_client_trap(connect, index, p1..p6). The shared kernel
      // objects answer it once the connection is a verified translated
      // IOSurfaceRoot held by the current task; everything else is refused
      // inside the display adapter without touching iokit::serve's native
      // state. Seed outputs stay guest pointers, never host addresses.
      return cider::unrosetta2::mach::iokit_user_client_trap(guest, args);
    default:
      return kKernNotSupported;
  }
}

}  // namespace cider::unrosetta2::mach
