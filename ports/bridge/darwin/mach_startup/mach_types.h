// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D4: Mach ABI constants for mach_startup.
//
// Mach traps return a kern_return_t in v0 with CF=0; they never use the BSD
// carry/errno convention. Message send/receive returns 0 on success or a
// MACH_SEND_*/MACH_RCV_* return code (also in v0 with CF=0).

#pragma once

#include <cstdint>

namespace cider::bridge::darwin::mach_startup {

// ---------------------------------------------------------------------------
// kern_return_t values from osfmk/mach/kern_return.h.
// ---------------------------------------------------------------------------
inline constexpr uint64_t kKernSuccess = 0;
inline constexpr uint64_t kKernInvalidAddress = 1;
inline constexpr uint64_t kKernProtectionFailure = 2;
inline constexpr uint64_t kKernNoSpace = 3;
inline constexpr uint64_t kKernInvalidArgument = 4;
inline constexpr uint64_t kKernFailure = 5;
inline constexpr uint64_t kKernResourceShortage = 6;
inline constexpr uint64_t kKernNotReceiver = 7;
inline constexpr uint64_t kKernNoAccess = 8;
inline constexpr uint64_t kKernMemoryFailure = 9;
inline constexpr uint64_t kKernMemoryError = 10;
inline constexpr uint64_t kKernAlreadyInSet = 11;
inline constexpr uint64_t kKernNotInSet = 12;
inline constexpr uint64_t kKernNameExists = 13;
inline constexpr uint64_t kKernAborted = 14;
inline constexpr uint64_t kKernInvalidName = 15;
inline constexpr uint64_t kKernInvalidTask = 16;
inline constexpr uint64_t kKernInvalidRight = 17;
inline constexpr uint64_t kKernInvalidValue = 18;
inline constexpr uint64_t kKernUrefsOverflow = 19;
inline constexpr uint64_t kKernInvalidCapability = 20;
inline constexpr uint64_t kKernRightExists = 21;
inline constexpr uint64_t kKernInvalidHost = 22;
inline constexpr uint64_t kKernNotSupported = 46;
inline constexpr uint64_t kKernOperationTimedOut = 49;

// ---------------------------------------------------------------------------
// x86_64 Mach trap numbers (osfmk/kern/syscall_sw.c).
// ---------------------------------------------------------------------------
inline constexpr uint32_t kTrapMachVmAllocate = 10;
inline constexpr uint32_t kTrapMachVmPurgableControl = 11;
inline constexpr uint32_t kTrapMachVmDeallocate = 12;
inline constexpr uint32_t kTrapMachVmProtect = 14;
inline constexpr uint32_t kTrapMachVmMap = 15;
inline constexpr uint32_t kTrapMachPortAllocate = 16;
inline constexpr uint32_t kTrapMachPortDeallocate = 18;
inline constexpr uint32_t kTrapMachPortModRefs = 19;
inline constexpr uint32_t kTrapMachPortMoveMember = 20;
inline constexpr uint32_t kTrapMachPortInsertRight = 21;
inline constexpr uint32_t kTrapMachPortInsertMember = 22;
inline constexpr uint32_t kTrapMachPortExtractMember = 23;
inline constexpr uint32_t kTrapMachPortConstruct = 24;
inline constexpr uint32_t kTrapMachPortDestruct = 25;
inline constexpr uint32_t kTrapMachMsg = 31;
inline constexpr uint32_t kTrapMachMsgOverwrite = 32;
inline constexpr uint32_t kTrapMachMsg2 = 47;

// ---------------------------------------------------------------------------
// MIG request IDs (gen/mig_names.inc).
// ---------------------------------------------------------------------------
inline constexpr uint32_t kMigHostInfo = 200;
inline constexpr uint32_t kMigHostPageSize = 202;
inline constexpr uint32_t kMigMachPortAllocate = 3204;
inline constexpr uint32_t kMigMachPortDestroy = 3205;
inline constexpr uint32_t kMigMachPortDeallocate = 3206;
inline constexpr uint32_t kMigMachPortGetRefs = 3207;
inline constexpr uint32_t kMigMachPortModRefs = 3208;
inline constexpr uint32_t kMigMachPortInsertRight = 3214;
inline constexpr uint32_t kMigMachPortConstruct = 3231;
inline constexpr uint32_t kMigMachPortDestruct = 3232;
inline constexpr uint32_t kMigTaskInfoFromUser = 3405;
inline constexpr uint32_t kMigMachVmAllocate = 4800;
inline constexpr uint32_t kMigMachVmDeallocate = 4801;
inline constexpr uint32_t kMigMachVmProtect = 4802;
inline constexpr uint32_t kMigMachVmMap = 4811;

// ---------------------------------------------------------------------------
// Mach port rights and message type dispositions (mach/port.h, mach/message.h).
// ---------------------------------------------------------------------------
inline constexpr uint32_t kMachPortNull = 0;
inline constexpr uint32_t kMachPortDead = 0xFFFFFFFFu;

inline constexpr uint32_t kMachPortRightSend = 0;
inline constexpr uint32_t kMachPortRightReceive = 1;
inline constexpr uint32_t kMachPortRightSendOnce = 2;
inline constexpr uint32_t kMachPortRightPortSet = 3;
inline constexpr uint32_t kMachPortRightDeadName = 4;

inline constexpr uint32_t kMachMsgTypeMoveReceive = 16;
inline constexpr uint32_t kMachMsgTypeMoveSend = 17;
inline constexpr uint32_t kMachMsgTypeMoveSendOnce = 18;
inline constexpr uint32_t kMachMsgTypeCopySend = 19;
inline constexpr uint32_t kMachMsgTypeMakeSend = 20;
inline constexpr uint32_t kMachMsgTypeMakeSendOnce = 21;
inline constexpr uint32_t kMachMsgTypeCopyReceive = 22;

// mach_port_options_t flags.
inline constexpr uint32_t kMpoInsertSendRight = 0x10;
inline constexpr uint32_t kMpoReplyPort = 0x1000;

// ---------------------------------------------------------------------------
// mach_msg options and return codes (mach/message.h).
// ---------------------------------------------------------------------------
inline constexpr uint64_t kMachSendMsg = 0x00000001ull;
inline constexpr uint64_t kMachRcvMsg = 0x00000002ull;
inline constexpr uint64_t kMachRcvLarge = 0x00000004ull;
inline constexpr uint64_t kMachRcvLargeIdentity = 0x00000008ull;
inline constexpr uint64_t kMachSendTimeout = 0x00000010ull;
inline constexpr uint64_t kMachSendInterrupt = 0x00000040ull;
inline constexpr uint64_t kMachSendNotify = 0x00000080ull;
inline constexpr uint64_t kMachRcvTimeout = 0x00000100ull;
inline constexpr uint64_t kMachRcvInterrupt = 0x00000400ull;
inline constexpr uint64_t kMach64MsgVector = 0x0000000100000000ull;

inline constexpr uint32_t kMachMsgBitsComplex = 0x80000000u;

inline constexpr uint32_t kMachMsgSuccess = 0;
inline constexpr uint32_t kMachSendInvalidData = 0x10000002;
inline constexpr uint32_t kMachSendInvalidDest = 0x10000003;
inline constexpr uint32_t kMachSendTimedOut = 0x10000004;
inline constexpr uint32_t kMachSendInvalidVoucher = 0x10000005;
inline constexpr uint32_t kMachSendInterrupted = 0x10000007;
inline constexpr uint32_t kMachSendMsgTooSmall = 0x10000008;
inline constexpr uint32_t kMachSendInvalidReply = 0x10000009;
inline constexpr uint32_t kMachSendInvalidRight = 0x1000000a;
inline constexpr uint32_t kMachSendInvalidNotify = 0x1000000b;
inline constexpr uint32_t kMachSendInvalidMemory = 0x1000000c;
inline constexpr uint32_t kMachSendNoBuffer = 0x1000000d;
inline constexpr uint32_t kMachSendTooLarge = 0x1000000e;
inline constexpr uint32_t kMachSendInvalidType = 0x1000000f;
inline constexpr uint32_t kMachSendInvalidHeader = 0x10000010;
inline constexpr uint32_t kMachSendInvalidTrailer = 0x10000011;
inline constexpr uint32_t kMachSendInvalidContext = 0x10000012;
inline constexpr uint32_t kMachSendInvalidOptions = 0x10000013;

inline constexpr uint32_t kMachRcvInvalidName = 0x10004002;
inline constexpr uint32_t kMachRcvTimedOut = 0x10004003;
inline constexpr uint32_t kMachRcvTooLarge = 0x10004004;
inline constexpr uint32_t kMachRcvInterrupted = 0x10004005;
inline constexpr uint32_t kMachRcvPortDied = 0x10004009;
inline constexpr uint32_t kMachRcvInvalidData = 0x10004008;

inline constexpr int32_t kMigBadId = -303;

// VM map flags used by direct traps and MIG mach_vm_map/allocate.
inline constexpr uint32_t kVmFlagsAnywhere = 0x1;
inline constexpr uint32_t kVmFlagsOverwrite = 0x4000;

// VM protection bits (vm_prot_t).
inline constexpr uint32_t kVmProtNone = 0;
inline constexpr uint32_t kVmProtRead = 1;
inline constexpr uint32_t kVmProtWrite = 2;
inline constexpr uint32_t kVmProtExecute = 4;
inline constexpr uint32_t kVmProtAll = 7;

}  // namespace cider::bridge::darwin::mach_startup
