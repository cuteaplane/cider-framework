// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B D3 (bsd-startup): public Darwin x86_64 ABI
// constants and structures used by the startup and shell syscall layers.

#pragma once

#include <cstddef>
#include <cstdint>

namespace cider::bridge::darwin::startup {

// ---------------------------------------------------------------------------
// BSD-class syscall numbers owned by D3 (see upstream gen/trap_names.inc B_*).
// ---------------------------------------------------------------------------
inline constexpr uint32_t kBsdChdir = 12;
inline constexpr uint32_t kBsdAccess = 33;
inline constexpr uint32_t kBsdSigaction = 46;
inline constexpr uint32_t kBsdSigprocmask = 48;
inline constexpr uint32_t kBsdReadlink = 58;
inline constexpr uint32_t kBsdGetpgrp = 81;
inline constexpr uint32_t kBsdGetrlimit = 194;
inline constexpr uint32_t kBsdGetattrlist = 220;
inline constexpr uint32_t kBsdFgetattrlist = 228;
inline constexpr uint32_t kBsdSysctlbyname = 274;
inline constexpr uint32_t kBsdSharedRegionCheckNp = 294;
inline constexpr uint32_t kBsdPthreadSigmask = 329;
inline constexpr uint32_t kBsdProcInfo = 336;
inline constexpr uint32_t kBsdReadNocancel = 396;
inline constexpr uint32_t kBsdWriteNocancel = 397;
inline constexpr uint32_t kBsdOpenNocancel = 398;
inline constexpr uint32_t kBsdCloseNocancel = 399;
inline constexpr uint32_t kBsdFcntlNocancel = 406;
inline constexpr uint32_t kBsdWritevNocancel = 412;
inline constexpr uint32_t kBsdPreadNocancel = 414;
inline constexpr uint32_t kBsdFsgetpath = 427;
inline constexpr uint32_t kBsdCsrctl = 483;
inline constexpr uint32_t kBsdGetentropy = 500;

// ---------------------------------------------------------------------------
// access(2) mode bits (identical numeric values to POSIX R/W/X_OK).
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinXOk = 1;
inline constexpr int32_t kDarwinWOk = 2;
inline constexpr int32_t kDarwinROk = 4;
inline constexpr int32_t kDarwinFOk = 0;

// ---------------------------------------------------------------------------
// Signals. XNU's raw __sigaction boundary passes a 24-byte kernel structure
// (handler, trampoline, mask, flags) while oldsig is the 16-byte user struct
// (handler, mask, flags).
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinSigBlock = 1;
inline constexpr int32_t kDarwinSigUnblock = 2;
inline constexpr int32_t kDarwinSigSetmask = 3;

inline constexpr int32_t kDarwinSigKill = 9;
inline constexpr int32_t kDarwinSigStop = 17;

inline constexpr int32_t kDarwinSaOnstack = 0x0001;
inline constexpr int32_t kDarwinSaRestart = 0x0002;
inline constexpr int32_t kDarwinSaResethand = 0x0004;
inline constexpr int32_t kDarwinSaNocldstop = 0x0008;
inline constexpr int32_t kDarwinSaNodefer = 0x0010;
inline constexpr int32_t kDarwinSaNocldwait = 0x0020;
inline constexpr int32_t kDarwinSaSiginfo = 0x0040;

// SIGKILL (bit 8) and SIGSTOP (bit 16) cannot be caught or blocked.
inline constexpr uint32_t kDarwinUncatchableMask =
    (uint32_t{1} << (kDarwinSigKill - 1)) |
    (uint32_t{1} << (kDarwinSigStop - 1));

struct DarwinSigActionKernel {
  uint64_t handler = 0;
  uint64_t tramp = 0;
  uint32_t mask = 0;
  int32_t flags = 0;
};
static_assert(sizeof(DarwinSigActionKernel) == 24,
              "Darwin kernel sigaction ABI is 24 bytes");
static_assert(offsetof(DarwinSigActionKernel, handler) == 0);
static_assert(offsetof(DarwinSigActionKernel, tramp) == 8);
static_assert(offsetof(DarwinSigActionKernel, mask) == 16);
static_assert(offsetof(DarwinSigActionKernel, flags) == 20);

struct DarwinSigActionUser {
  uint64_t handler = 0;
  uint32_t mask = 0;
  int32_t flags = 0;
};
static_assert(sizeof(DarwinSigActionUser) == 16,
              "Darwin user sigaction ABI is 16 bytes");
static_assert(offsetof(DarwinSigActionUser, handler) == 0);
static_assert(offsetof(DarwinSigActionUser, mask) == 8);
static_assert(offsetof(DarwinSigActionUser, flags) == 12);

// ---------------------------------------------------------------------------
// getrlimit(2): Darwin resource numbers 0..8 and 16-byte rlimit layout.
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinRlimitCpu = 0;
inline constexpr int32_t kDarwinRlimitFsize = 1;
inline constexpr int32_t kDarwinRlimitData = 2;
inline constexpr int32_t kDarwinRlimitStack = 3;
inline constexpr int32_t kDarwinRlimitCore = 4;
inline constexpr int32_t kDarwinRlimitAs = 5;
inline constexpr int32_t kDarwinRlimitMemlock = 6;
inline constexpr int32_t kDarwinRlimitNproc = 7;
inline constexpr int32_t kDarwinRlimitNofile = 8;
inline constexpr int32_t kDarwinRlimitMax = kDarwinRlimitNofile;

struct DarwinRlimit {
  uint64_t cur = 0;
  uint64_t max = 0;
};
static_assert(sizeof(DarwinRlimit) == 16,
              "Darwin struct rlimit is 16 bytes");

// ---------------------------------------------------------------------------
// getattrlist(2) structures and attribute bitmaps.
// ---------------------------------------------------------------------------
inline constexpr uint16_t kDarwinAttrBitMapCount = 5;
inline constexpr uint32_t kDarwinFsOptionNoFollow = 0x1;
inline constexpr uint32_t kDarwinFsOptionReportFullSize = 0x4;
inline constexpr uint32_t kDarwinFsOptionPackInvalAttrs = 0x8;
inline constexpr uint32_t kDarwinFsOptionNoFollowAny = 0x800;

struct DarwinAttrList {
  uint16_t bitmapcount = 0;
  uint16_t reserved = 0;
  uint32_t commonattr = 0;
  uint32_t volattr = 0;
  uint32_t dirattr = 0;
  uint32_t fileattr = 0;
  uint32_t forkattr = 0;
};
static_assert(sizeof(DarwinAttrList) == 24,
              "Darwin struct attrlist is 24 bytes");
static_assert(offsetof(DarwinAttrList, commonattr) == 4);
static_assert(offsetof(DarwinAttrList, volattr) == 8);
static_assert(offsetof(DarwinAttrList, dirattr) == 12);
static_assert(offsetof(DarwinAttrList, fileattr) == 16);
static_assert(offsetof(DarwinAttrList, forkattr) == 20);

// Common attributes (bsd/sys/attr.h).
inline constexpr uint32_t kAttrCmnName = 0x00000001u;
inline constexpr uint32_t kAttrCmnDevId = 0x00000002u;
inline constexpr uint32_t kAttrCmnFsId = 0x00000004u;
inline constexpr uint32_t kAttrCmnObjType = 0x00000008u;
inline constexpr uint32_t kAttrCmnObjTag = 0x00000010u;
inline constexpr uint32_t kAttrCmnObjId = 0x00000020u;
inline constexpr uint32_t kAttrCmnObjPermanentId = 0x00000040u;
inline constexpr uint32_t kAttrCmnParObjId = 0x00000080u;
inline constexpr uint32_t kAttrCmnScript = 0x00000100u;
inline constexpr uint32_t kAttrCmnCrTime = 0x00000200u;
inline constexpr uint32_t kAttrCmnModTime = 0x00000400u;
inline constexpr uint32_t kAttrCmnChgTime = 0x00000800u;
inline constexpr uint32_t kAttrCmnAccTime = 0x00001000u;
inline constexpr uint32_t kAttrCmnBkupTime = 0x00002000u;
inline constexpr uint32_t kAttrCmnFndrInfo = 0x00004000u;
inline constexpr uint32_t kAttrCmnOwnerId = 0x00008000u;
inline constexpr uint32_t kAttrCmnGrpId = 0x00010000u;
inline constexpr uint32_t kAttrCmnAccessMask = 0x00020000u;
inline constexpr uint32_t kAttrCmnFlags = 0x00040000u;
inline constexpr uint32_t kAttrCmnGenCount2 = 0x00080000u;
inline constexpr uint32_t kAttrCmnDocumentId = 0x00100000u;
inline constexpr uint32_t kAttrCmnUserAccess = 0x00200000u;
inline constexpr uint32_t kAttrCmnExtendedSecurity = 0x00400000u;
inline constexpr uint32_t kAttrCmnUuid = 0x00800000u;
inline constexpr uint32_t kAttrCmnGrpUuid = 0x01000000u;
inline constexpr uint32_t kAttrCmnFileId = 0x02000000u;
inline constexpr uint32_t kAttrCmnParentId = 0x04000000u;
inline constexpr uint32_t kAttrCmnFullPath = 0x08000000u;
inline constexpr uint32_t kAttrCmnAddedTime = 0x10000000u;
inline constexpr uint32_t kAttrCmnError = 0x20000000u;
inline constexpr uint32_t kAttrCmnDataProtectFlags = 0x40000000u;
inline constexpr uint32_t kAttrCmnReturnedAttrs = 0x80000000u;

inline constexpr uint32_t kDarwinCommonKnownMask = 0x7FFFFFFFu;

inline constexpr uint32_t kAttrDirLinkCount = 0x00000001u;
inline constexpr uint32_t kAttrDirEntryCount = 0x00000002u;
inline constexpr uint32_t kAttrDirMountStatus = 0x00000004u;
inline constexpr uint32_t kAttrDirAllocSize = 0x00000008u;
inline constexpr uint32_t kAttrDirIosize = 0x00000010u;
inline constexpr uint32_t kAttrDirDataLength = 0x00000020u;
inline constexpr uint32_t kDarwinDirKnownMask = 0x3Fu;

inline constexpr uint32_t kAttrFileLinkCount = 0x00000001u;
inline constexpr uint32_t kAttrFileDataLength = 0x00000002u;
inline constexpr uint32_t kAttrFileAllocSize = 0x00000004u;
inline constexpr uint32_t kAttrFileIosize = 0x00000008u;
inline constexpr uint32_t kAttrFileClumpSize = 0x00000010u;
inline constexpr uint32_t kAttrFileDevType = 0x00000020u;
inline constexpr uint32_t kAttrFileDevId = 0x00000040u;
inline constexpr uint32_t kAttrFileRdev = 0x00000080u;
inline constexpr uint32_t kAttrFileViewOffset = 0x00000100u;
inline constexpr uint32_t kAttrFileSparse = 0x00001000u;
inline constexpr uint32_t kAttrFileTpk = 0x00002000u;
inline constexpr uint32_t kDarwinFileKnownMask = 0x37FFu & ~0x800u;

inline constexpr uint32_t kAttrVolInfo = 0x80000000u;
inline constexpr uint32_t kAttrVolFsType = 0x00000001u;
inline constexpr uint32_t kAttrVolSignature = 0x00000002u;
inline constexpr uint32_t kAttrVolSize = 0x00000004u;
inline constexpr uint32_t kAttrVolSpaceFree = 0x00000008u;
inline constexpr uint32_t kAttrVolSpaceAvail = 0x00000010u;
inline constexpr uint32_t kAttrVolMinAllocation = 0x00000020u;
inline constexpr uint32_t kAttrVolAllocationBlocks = 0x00000040u;
inline constexpr uint32_t kAttrVolIoSize = 0x00000080u;
inline constexpr uint32_t kAttrVolMountPoint = 0x00001000u;
inline constexpr uint32_t kAttrVolName = 0x00002000u;
inline constexpr uint32_t kAttrVolMountFlags = 0x00004000u;
inline constexpr uint32_t kAttrVolMountedDevice = 0x00008000u;
inline constexpr uint32_t kAttrVolEncodingsUsed = 0x00010000u;
inline constexpr uint32_t kAttrVolCapabilities = 0x00020000u;
inline constexpr uint32_t kAttrVolUuid = 0x00040000u;
inline constexpr uint32_t kAttrVolMountExtFlags = 0x00080000u;
inline constexpr uint32_t kAttrVolFsTypeName = 0x00100000u;
inline constexpr uint32_t kAttrVolFsSubType = 0x00200000u;
inline constexpr uint32_t kAttrVolOwner = 0x00400000u;
inline constexpr uint32_t kAttrVolSpaceUsed = 0x00800000u;
inline constexpr uint32_t kAttrVolQuotaSize = 0x10000000u;
inline constexpr uint32_t kAttrVolReservedSize = 0x20000000u;
inline constexpr uint32_t kAttrVolAttributes = 0x40000000u;
inline constexpr uint32_t kDarwinVolKnownMask =
    kAttrVolInfo | kAttrVolFsType | kAttrVolSignature | kAttrVolSize |
    kAttrVolSpaceFree | kAttrVolSpaceAvail | kAttrVolMinAllocation |
    kAttrVolAllocationBlocks | kAttrVolIoSize | 0x00000100u |
    0x00000200u | 0x00000400u | 0x00000800u | kAttrVolMountPoint |
    kAttrVolName | kAttrVolMountFlags | kAttrVolMountedDevice |
    kAttrVolEncodingsUsed | kAttrVolCapabilities | kAttrVolUuid |
    kAttrVolMountExtFlags | kAttrVolFsTypeName | kAttrVolFsSubType |
    kAttrVolOwner | kAttrVolSpaceUsed | kAttrVolQuotaSize |
    kAttrVolReservedSize | kAttrVolAttributes;

// ---------------------------------------------------------------------------
// proc_info call and flavor numbers (bsd/sys/proc_info.h).
// ---------------------------------------------------------------------------
inline constexpr int32_t kProcInfoCallPidInfo = 2;
inline constexpr int32_t kProcPidTaskAllInfo = 2;
inline constexpr int32_t kProcPidTBsdInfo = 3;
inline constexpr int32_t kProcPidTaskInfo = 4;
inline constexpr int32_t kProcPidPathInfo = 11;
inline constexpr int32_t kProcPidTShortBsdInfo = 13;
inline constexpr int32_t kProcPidUniqIdentifierInfo = 17;
inline constexpr int32_t kProcPidTBsdInfoWithUniqId = 18;
inline constexpr int32_t kProcPidCoalitionInfo = 20;
inline constexpr int32_t kProcPidPlatformInfo = 30;

inline constexpr uint32_t kProcPlatformMacOS = 1;
inline constexpr uint32_t kProcFlagLp64 = 0x10;
inline constexpr uint32_t kProcStatusRun = 2;

// ---------------------------------------------------------------------------
// csrctl(483) operations.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kDarwinCsrSyscallCheck = 0;
inline constexpr uint32_t kDarwinCsrSyscallGetActiveConfig = 1;

}  // namespace cider::bridge::darwin::startup
