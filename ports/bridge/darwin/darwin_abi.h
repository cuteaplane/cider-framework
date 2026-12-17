// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Darwin x86_64 ABI constants and translations.
//
// This header is host-independent: it defines the guest-visible Darwin
// syscall numbers, error numbers, flags, ioctl requests and structure layouts
// used by the BSD/Mach/machdep bridge. Host errno conversion helpers are
// declared here and implemented in darwin_abi.cpp against the host <cerrno>.

#pragma once

#include <cstddef>
#include <cstdint>

namespace cider::bridge::darwin {

// ---------------------------------------------------------------------------
// x86_64 Darwin syscall encoding: class in bits 24..31, call in bits 0..23.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kSyscallClassShift = 24;
inline constexpr uint32_t kSyscallClassMask = 0xFFu;
inline constexpr uint32_t kSyscallNumberMask = 0x00FFFFFFu;

inline constexpr uint32_t kSyscallClassMach = 0x01u;
inline constexpr uint32_t kSyscallClassBsd = 0x02u;
inline constexpr uint32_t kSyscallClassMachdep = 0x03u;

inline constexpr uint32_t darwin_syscall(uint32_t class_code,
                                         uint32_t number) noexcept {
  return (class_code << kSyscallClassShift) | (number & kSyscallNumberMask);
}

// ---------------------------------------------------------------------------
// BSD-class call numbers required by the dynamic CLI surface.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kBsdExit = 1;
inline constexpr uint32_t kBsdRead = 3;
inline constexpr uint32_t kBsdWrite = 4;
inline constexpr uint32_t kBsdOpen = 5;
inline constexpr uint32_t kBsdClose = 6;
inline constexpr uint32_t kBsdGetpid = 20;
inline constexpr uint32_t kBsdGetuid = 24;
inline constexpr uint32_t kBsdGeteuid = 25;
inline constexpr uint32_t kBsdGetppid = 39;
inline constexpr uint32_t kBsdGetegid = 43;
inline constexpr uint32_t kBsdGetgid = 47;
inline constexpr uint32_t kBsdIoctl = 54;
inline constexpr uint32_t kBsdMunmap = 73;
inline constexpr uint32_t kBsdMprotect = 74;
inline constexpr uint32_t kBsdFcntl = 92;
inline constexpr uint32_t kBsdWritev = 121;
inline constexpr uint32_t kBsdPread = 153;
inline constexpr uint32_t kBsdCsops = 169;
inline constexpr uint32_t kBsdMmap = 197;
inline constexpr uint32_t kBsdLseek = 199;
inline constexpr uint32_t kBsdSysctl = 202;
inline constexpr uint32_t kBsdIssetugid = 327;
inline constexpr uint32_t kBsdStat64 = 338;
inline constexpr uint32_t kBsdFstat64 = 339;
inline constexpr uint32_t kBsdLstat64 = 340;
inline constexpr uint32_t kBsdBsdthreadRegister = 366;
inline constexpr uint32_t kBsdOpenat = 463;

inline constexpr uint32_t kRawBsdExit = darwin_syscall(kSyscallClassBsd, kBsdExit);
inline constexpr uint32_t kRawBsdRead = darwin_syscall(kSyscallClassBsd, kBsdRead);
inline constexpr uint32_t kRawBsdWrite = darwin_syscall(kSyscallClassBsd, kBsdWrite);
inline constexpr uint32_t kRawBsdOpen = darwin_syscall(kSyscallClassBsd, kBsdOpen);
inline constexpr uint32_t kRawBsdClose = darwin_syscall(kSyscallClassBsd, kBsdClose);
inline constexpr uint32_t kRawBsdGetpid = darwin_syscall(kSyscallClassBsd, kBsdGetpid);
inline constexpr uint32_t kRawBsdGetuid = darwin_syscall(kSyscallClassBsd, kBsdGetuid);
inline constexpr uint32_t kRawBsdGeteuid = darwin_syscall(kSyscallClassBsd, kBsdGeteuid);
inline constexpr uint32_t kRawBsdGetppid = darwin_syscall(kSyscallClassBsd, kBsdGetppid);
inline constexpr uint32_t kRawBsdGetegid = darwin_syscall(kSyscallClassBsd, kBsdGetegid);
inline constexpr uint32_t kRawBsdGetgid = darwin_syscall(kSyscallClassBsd, kBsdGetgid);
inline constexpr uint32_t kRawBsdIoctl = darwin_syscall(kSyscallClassBsd, kBsdIoctl);
inline constexpr uint32_t kRawBsdMunmap = darwin_syscall(kSyscallClassBsd, kBsdMunmap);
inline constexpr uint32_t kRawBsdMprotect = darwin_syscall(kSyscallClassBsd, kBsdMprotect);
inline constexpr uint32_t kRawBsdFcntl = darwin_syscall(kSyscallClassBsd, kBsdFcntl);
inline constexpr uint32_t kRawBsdWritev = darwin_syscall(kSyscallClassBsd, kBsdWritev);
inline constexpr uint32_t kRawBsdPread = darwin_syscall(kSyscallClassBsd, kBsdPread);
inline constexpr uint32_t kRawBsdCsops = darwin_syscall(kSyscallClassBsd, kBsdCsops);
inline constexpr uint32_t kRawBsdMmap = darwin_syscall(kSyscallClassBsd, kBsdMmap);
inline constexpr uint32_t kRawBsdLseek = darwin_syscall(kSyscallClassBsd, kBsdLseek);
inline constexpr uint32_t kRawBsdSysctl = darwin_syscall(kSyscallClassBsd, kBsdSysctl);
inline constexpr uint32_t kRawBsdIssetugid = darwin_syscall(kSyscallClassBsd, kBsdIssetugid);
inline constexpr uint32_t kRawBsdStat64 = darwin_syscall(kSyscallClassBsd, kBsdStat64);
inline constexpr uint32_t kRawBsdFstat64 = darwin_syscall(kSyscallClassBsd, kBsdFstat64);
inline constexpr uint32_t kRawBsdLstat64 = darwin_syscall(kSyscallClassBsd, kBsdLstat64);
inline constexpr uint32_t kRawBsdBsdthreadRegister =
    darwin_syscall(kSyscallClassBsd, kBsdBsdthreadRegister);
inline constexpr uint32_t kRawBsdOpenat = darwin_syscall(kSyscallClassBsd, kBsdOpenat);

// ---------------------------------------------------------------------------
// Mach-class and machdep call numbers.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kMachReplyPort = 26;
inline constexpr uint32_t kMachThreadSelfTrap = 27;
inline constexpr uint32_t kMachTaskSelfTrap = 28;
inline constexpr uint32_t kMachHostSelfTrap = 29;
inline constexpr uint32_t kMachTimebaseInfoTrap = 89;

inline constexpr uint32_t kRawMachReplyPort =
    darwin_syscall(kSyscallClassMach, kMachReplyPort);
inline constexpr uint32_t kRawMachThreadSelfTrap =
    darwin_syscall(kSyscallClassMach, kMachThreadSelfTrap);
inline constexpr uint32_t kRawMachTaskSelfTrap =
    darwin_syscall(kSyscallClassMach, kMachTaskSelfTrap);
inline constexpr uint32_t kRawMachHostSelfTrap =
    darwin_syscall(kSyscallClassMach, kMachHostSelfTrap);
inline constexpr uint32_t kRawMachTimebaseInfoTrap =
    darwin_syscall(kSyscallClassMach, kMachTimebaseInfoTrap);

// ARM uses negative Mach call numbers for mach_absolute_time (-3) and
// mach_continuous_time (-4). The equivalent low-24-bit values are accepted on
// the x86_64 bridge as time stubs as well.
inline constexpr uint32_t kMachAbsoluteTimeTrap = 0x00FFFFFDu;   // -3 in 24 bits
inline constexpr uint32_t kMachContinuousTimeTrap = 0x00FFFFFCu; // -4 in 24 bits
inline constexpr uint32_t kRawMachAbsoluteTimeTrap =
    darwin_syscall(kSyscallClassMach, kMachAbsoluteTimeTrap);
inline constexpr uint32_t kRawMachContinuousTimeTrap =
    darwin_syscall(kSyscallClassMach, kMachContinuousTimeTrap);

// Machdep thread_fast_set_cthread_self: raw Darwin syscall 0x3000003
// (class 3, call number 3).
inline constexpr uint32_t kMachdepThreadFastSetCthreadSelf = 3;
inline constexpr uint32_t kRawMachdepThreadFastSetCthreadSelf = 0x3000003u;

// Default timebase constants from the upstream Darwin kernel reference:
// ticks * numer / denom = nanoseconds.
inline constexpr uint32_t kDefaultTimebaseNumer = 125;
inline constexpr uint32_t kDefaultTimebaseDenom = 3;

// ---------------------------------------------------------------------------
// Darwin errno values (exact XNU numbers).
// ---------------------------------------------------------------------------
enum DarwinErrno : int32_t {
  kDarwinEPERM = 1,
  kDarwinENOENT = 2,
  kDarwinESRCH = 3,
  kDarwinEINTR = 4,
  kDarwinEIO = 5,
  kDarwinENXIO = 6,
  kDarwinE2BIG = 7,
  kDarwinENOEXEC = 8,
  kDarwinEBADF = 9,
  kDarwinECHILD = 10,
  kDarwinEDEADLK = 11,
  kDarwinENOMEM = 12,
  kDarwinEACCES = 13,
  kDarwinEFAULT = 14,
  kDarwinENOTBLK = 15,
  kDarwinEBUSY = 16,
  kDarwinEEXIST = 17,
  kDarwinEXDEV = 18,
  kDarwinENODEV = 19,
  kDarwinENOTDIR = 20,
  kDarwinEISDIR = 21,
  kDarwinEINVAL = 22,
  kDarwinENFILE = 23,
  kDarwinEMFILE = 24,
  kDarwinENOTTY = 25,
  kDarwinETXTBSY = 26,
  kDarwinEFBIG = 27,
  kDarwinENOSPC = 28,
  kDarwinESPIPE = 29,
  kDarwinEROFS = 30,
  kDarwinEMLINK = 31,
  kDarwinEPIPE = 32,
  kDarwinEDOM = 33,
  kDarwinERANGE = 34,
  kDarwinEAGAIN = 35,
  kDarwinEINPROGRESS = 36,
  kDarwinEALREADY = 37,
  kDarwinENOTSOCK = 38,
  kDarwinEDESTADDRREQ = 39,
  kDarwinEMSGSIZE = 40,
  kDarwinEPROTOTYPE = 41,
  kDarwinENOPROTOOPT = 42,
  kDarwinEPROTONOSUPPORT = 43,
  kDarwinESOCKTNOSUPPORT = 44,
  kDarwinENOTSUP = 45,
  kDarwinEPFNOSUPPORT = 46,
  kDarwinEAFNOSUPPORT = 47,
  kDarwinEADDRINUSE = 48,
  kDarwinEADDRNOTAVAIL = 49,
  kDarwinENETDOWN = 50,
  kDarwinENETUNREACH = 51,
  kDarwinENETRESET = 52,
  kDarwinECONNABORTED = 53,
  kDarwinECONNRESET = 54,
  kDarwinENOBUFS = 55,
  kDarwinEISCONN = 56,
  kDarwinENOTCONN = 57,
  kDarwinESHUTDOWN = 58,
  kDarwinETOOMANYREFS = 59,
  kDarwinETIMEDOUT = 60,
  kDarwinECONNREFUSED = 61,
  kDarwinELOOP = 62,
  kDarwinENAMETOOLONG = 63,
  kDarwinEHOSTDOWN = 64,
  kDarwinEHOSTUNREACH = 65,
  kDarwinENOTEMPTY = 66,
  kDarwinEPROCLIM = 67,
  kDarwinEUSERS = 68,
  kDarwinEDQUOT = 69,
  kDarwinESTALE = 70,
  kDarwinEREMOTE = 71,
  kDarwinEBADRPC = 72,
  kDarwinERPCMISMATCH = 73,
  kDarwinEPROGUNAVAIL = 74,
  kDarwinEPROGMISMATCH = 75,
  kDarwinEPROCUNAVAIL = 76,
  kDarwinENOLCK = 77,
  kDarwinENOSYS = 78,
  kDarwinEFTYPE = 79,
  kDarwinEAUTH = 80,
  kDarwinENEEDAUTH = 81,
  kDarwinEPWROFF = 82,
  kDarwinEDEVERR = 83,
  kDarwinEOVERFLOW = 84,
  kDarwinEBADEXEC = 85,
  kDarwinEBADARCH = 86,
  kDarwinESHLIBVERS = 87,
  kDarwinEBADMACHO = 88,
  kDarwinECANCELED = 89,
  kDarwinEIDRM = 90,
  kDarwinENOMSG = 91,
  kDarwinEILSEQ = 92,
  kDarwinENOATTR = 93,
  kDarwinEBADMSG = 94,
  kDarwinEMULTIHOP = 95,
  kDarwinENODATA = 96,
  kDarwinENOLINK = 97,
  kDarwinENOSR = 98,
  kDarwinENOSTR = 99,
  kDarwinEPROTO = 100,
  kDarwinETIME = 101,
  kDarwinEOPNOTSUPP = 102,
  kDarwinENOPOLICY = 103,
  kDarwinENOTRECOVERABLE = 104,
  kDarwinEOWNERDEAD = 105,
  kDarwinEQFULL = 106,
};

// Linux errno (host) -> Darwin errno (guest). Unknown values map to EIO (5).
int32_t darwin_errno_from_linux(int linux_errno) noexcept;

// Darwin errno (guest) -> Linux errno (host). Unknown values map to EIO.
int32_t linux_errno_from_darwin(int32_t darwin_errno) noexcept;

// ---------------------------------------------------------------------------
// open(2) flags.
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinO_RDONLY = 0x0;
inline constexpr int32_t kDarwinO_WRONLY = 0x1;
inline constexpr int32_t kDarwinO_RDWR = 0x2;
inline constexpr int32_t kDarwinO_ACCMODE = 0x3;
inline constexpr int32_t kDarwinO_NONBLOCK = 0x4;
inline constexpr int32_t kDarwinO_APPEND = 0x8;
inline constexpr int32_t kDarwinO_SHLOCK = 0x10;
inline constexpr int32_t kDarwinO_EXLOCK = 0x20;
inline constexpr int32_t kDarwinO_ASYNC = 0x40;
inline constexpr int32_t kDarwinO_NOFOLLOW = 0x100;
inline constexpr int32_t kDarwinO_CREAT = 0x200;
inline constexpr int32_t kDarwinO_TRUNC = 0x400;
inline constexpr int32_t kDarwinO_EXCL = 0x800;
inline constexpr int32_t kDarwinO_EVTONLY = 0x8000;
inline constexpr int32_t kDarwinO_NOCTTY = 0x20000;
inline constexpr int32_t kDarwinO_DIRECTORY = 0x100000;
inline constexpr int32_t kDarwinO_SYMLINK = 0x200000;
inline constexpr int32_t kDarwinO_DSYNC = 0x400000;
inline constexpr int32_t kDarwinO_CLOEXEC = 0x1000000;
inline constexpr int32_t kDarwinO_CLOFORK = 0x8000000;
inline constexpr int32_t kDarwinO_NOFOLLOW_ANY = 0x20000000;

int32_t darwin_open_flags_to_linux(int32_t darwin_flags) noexcept;
int32_t darwin_open_flags_from_linux(int32_t linux_flags) noexcept;

// ---------------------------------------------------------------------------
// mmap/mprotect/munmap and lseek constants.
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinProtNone = 0x0;
inline constexpr int32_t kDarwinProtRead = 0x1;
inline constexpr int32_t kDarwinProtWrite = 0x2;
inline constexpr int32_t kDarwinProtExec = 0x4;

inline constexpr int32_t kDarwinMapShared = 0x1;
inline constexpr int32_t kDarwinMapPrivate = 0x2;
inline constexpr int32_t kDarwinMapFixed = 0x10;
inline constexpr int32_t kDarwinMapNoreserve = 0x40;
inline constexpr int32_t kDarwinMapJit = 0x800;
inline constexpr int32_t kDarwinMapAnon = 0x1000;

inline constexpr int32_t kDarwinSeekSet = 0;
inline constexpr int32_t kDarwinSeekCur = 1;
inline constexpr int32_t kDarwinSeekEnd = 2;

// ---------------------------------------------------------------------------
// fcntl(2) commands (Darwin values).
// ---------------------------------------------------------------------------
inline constexpr int32_t kDarwinF_DUPFD = 0;
inline constexpr int32_t kDarwinF_GETFD = 1;
inline constexpr int32_t kDarwinF_SETFD = 2;
inline constexpr int32_t kDarwinF_GETFL = 3;
inline constexpr int32_t kDarwinF_SETFL = 4;
inline constexpr int32_t kDarwinF_GETOWN = 5;
inline constexpr int32_t kDarwinF_SETOWN = 6;
inline constexpr int32_t kDarwinF_GETLK = 7;
inline constexpr int32_t kDarwinF_SETLK = 8;
inline constexpr int32_t kDarwinF_SETLKW = 9;
inline constexpr int32_t kDarwinF_SETLKWTIMEOUT = 10;
inline constexpr int32_t kDarwinF_RDADVISE = 44;
inline constexpr int32_t kDarwinF_RDAHEAD = 45;
inline constexpr int32_t kDarwinF_NOCACHE = 48;
inline constexpr int32_t kDarwinF_GETPATH = 50;
inline constexpr int32_t kDarwinF_FULLFSYNC = 51;
inline constexpr int32_t kDarwinF_FREEZE_FS = 53;
inline constexpr int32_t kDarwinF_THAW_FS = 54;
inline constexpr int32_t kDarwinF_ADDSIGS = 59;
inline constexpr int32_t kDarwinF_ADDFILESIGS = 61;
inline constexpr int32_t kDarwinF_GETPROTECTIONCLASS = 63;
inline constexpr int32_t kDarwinF_SETPROTECTIONCLASS = 64;
inline constexpr int32_t kDarwinF_DUPFD_CLOEXEC = 67;
inline constexpr int32_t kDarwinF_SETNOSIGPIPE = 73;
inline constexpr int32_t kDarwinF_GETNOSIGPIPE = 74;
inline constexpr int32_t kDarwinF_ADDFILESIGS_FOR_DYLD_SIM = 83;
inline constexpr int32_t kDarwinF_BARRIERFSYNC = 85;
inline constexpr int32_t kDarwinF_SETLKWTIMEOUT_93 = 93;
inline constexpr int32_t kDarwinF_OFD_SETLK = 90;
inline constexpr int32_t kDarwinF_OFD_SETLKW = 91;
inline constexpr int32_t kDarwinF_OFD_GETLK = 92;
inline constexpr int32_t kDarwinF_SETCONFINED = 95;
inline constexpr int32_t kDarwinF_GETCONFINED = 96;
inline constexpr int32_t kDarwinF_ADDFILESIGS_RETURN = 97;
inline constexpr int32_t kDarwinF_CHECK_LV = 98;
inline constexpr int32_t kDarwinF_SPECULATIVE_READ = 101;
inline constexpr int32_t kDarwinF_GETPATH_NOFIRMLINK = 102;
inline constexpr int32_t kDarwinF_ADDFILESUPP = 104;

// ---------------------------------------------------------------------------
// ioctl requests used by basic CLI tooling.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kDarwinIoctlTioCgeta = 0x40487413u;
inline constexpr uint32_t kDarwinIoctlTioCseta = 0x80487414u;
inline constexpr uint32_t kDarwinIoctlTioCsetaw = 0x80487415u;
inline constexpr uint32_t kDarwinIoctlTioCsetaf = 0x80487416u;
inline constexpr uint32_t kDarwinIoctlTioCgwinsz = 0x40087468u;
inline constexpr uint32_t kDarwinIoctlTioCswinsz = 0x80087467u;
inline constexpr uint32_t kDarwinIoctlTioCgpgrp = 0x40047477u;
inline constexpr uint32_t kDarwinIoctlTioCspgrp = 0x80047476u;
inline constexpr uint32_t kDarwinIoctlFionread = 0x4004667Fu;
inline constexpr uint32_t kDarwinIoctlFionbio = 0x8004667Eu;
inline constexpr uint32_t kDarwinIoctlFioclex = 0x20006601u;
inline constexpr uint32_t kDarwinIoctlFionclex = 0x20006602u;

// ---------------------------------------------------------------------------
// Mach kern_return_t subset and openat constants.
// ---------------------------------------------------------------------------
inline constexpr uint64_t kKernSuccess = 0;
inline constexpr uint64_t kKernInvalidAddress = 1;
inline constexpr uint64_t kKernProtectionFailure = 2;
inline constexpr uint64_t kKernNoSpace = 3;
inline constexpr uint64_t kKernInvalidArgument = 4;
inline constexpr uint64_t kKernFailure = 5;
inline constexpr uint64_t kKernNotSupported = 46;

inline constexpr int32_t kDarwinAT_FDCWD = -2;
inline constexpr int32_t kDarwinAT_EACCESS = 0x10;
inline constexpr int32_t kDarwinAT_SYMLINK_NOFOLLOW = 0x20;
inline constexpr int32_t kDarwinAT_REMOVEDIR = 0x80;

// Guest path limit matches Darwin PATH_MAX (1024 bytes including NUL).
inline constexpr size_t kDarwinPathMax = 1024;
inline constexpr size_t kDarwinHostPathMax = 4096;

// ---------------------------------------------------------------------------
// Darwin structures.
// ---------------------------------------------------------------------------
struct DarwinTimespec {
  int64_t sec = 0;
  int64_t nsec = 0;
};
static_assert(sizeof(DarwinTimespec) == 16, "DarwinTimespec must be 16 bytes");

// Darwin x86_64 struct stat64 / stat (INODE64 layout), 144 bytes.
struct DarwinStat64 {
  int32_t dev = 0;
  uint16_t mode = 0;
  uint16_t nlink = 0;
  uint64_t ino = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  int32_t rdev = 0;
  int32_t pad0 = 0;
  DarwinTimespec atime{};
  DarwinTimespec mtime{};
  DarwinTimespec ctime{};
  DarwinTimespec birthtime{};
  int64_t size = 0;
  int64_t blocks = 0;
  int32_t blksize = 0;
  uint32_t flags = 0;
  uint32_t gen = 0;
  int32_t lspare = 0;
  int64_t qspare[2] = {0, 0};
};

static_assert(sizeof(DarwinStat64) == 144, "DarwinStat64 must be 144 bytes");
static_assert(offsetof(DarwinStat64, dev) == 0, "DarwinStat64.dev offset");
static_assert(offsetof(DarwinStat64, mode) == 4, "DarwinStat64.mode offset");
static_assert(offsetof(DarwinStat64, nlink) == 6, "DarwinStat64.nlink offset");
static_assert(offsetof(DarwinStat64, ino) == 8, "DarwinStat64.ino offset");
static_assert(offsetof(DarwinStat64, uid) == 16, "DarwinStat64.uid offset");
static_assert(offsetof(DarwinStat64, gid) == 20, "DarwinStat64.gid offset");
static_assert(offsetof(DarwinStat64, rdev) == 24, "DarwinStat64.rdev offset");
static_assert(offsetof(DarwinStat64, atime) == 32, "DarwinStat64.atime offset");
static_assert(offsetof(DarwinStat64, mtime) == 48, "DarwinStat64.mtime offset");
static_assert(offsetof(DarwinStat64, ctime) == 64, "DarwinStat64.ctime offset");
static_assert(offsetof(DarwinStat64, birthtime) == 80,
              "DarwinStat64.birthtime offset");
static_assert(offsetof(DarwinStat64, size) == 96, "DarwinStat64.size offset");
static_assert(offsetof(DarwinStat64, blocks) == 104,
              "DarwinStat64.blocks offset");
static_assert(offsetof(DarwinStat64, blksize) == 112,
              "DarwinStat64.blksize offset");
static_assert(offsetof(DarwinStat64, flags) == 116,
              "DarwinStat64.flags offset");
static_assert(offsetof(DarwinStat64, gen) == 120, "DarwinStat64.gen offset");
static_assert(offsetof(DarwinStat64, lspare) == 124,
              "DarwinStat64.lspare offset");
static_assert(offsetof(DarwinStat64, qspare) == 128,
              "DarwinStat64.qspare offset");

// Darwin struct iovec on x86_64 is 16 bytes (same field layout as Linux).
struct DarwinIovec {
  uint64_t iov_base = 0;
  uint64_t iov_len = 0;
};
static_assert(sizeof(DarwinIovec) == 16, "DarwinIovec must be 16 bytes");

// Intermediate host stat view consumed by darwin_stat64_from_host().
// Values follow the POSIX/Linux host struct stat conventions; rdev is
// converted with dev_from_linux() and birthtime falls back to ctime when
// has_birthtime is false.
struct HostStat {
  uint64_t dev = 0;
  uint64_t ino = 0;
  uint32_t mode = 0;
  uint32_t nlink = 0;
  uint32_t uid = 0;
  uint32_t gid = 0;
  uint64_t rdev = 0;
  int64_t size = 0;
  int64_t blocks = 0;
  int32_t blksize = 0;
  int64_t atime_sec = 0;
  int64_t atime_nsec = 0;
  int64_t mtime_sec = 0;
  int64_t mtime_nsec = 0;
  int64_t ctime_sec = 0;
  int64_t ctime_nsec = 0;
  int64_t birthtime_sec = 0;
  int64_t birthtime_nsec = 0;
  bool has_birthtime = false;
  uint32_t flags = 0;
};

// Linux dev_t (major in bits 8..19, minor in bits 0..7 and 20..31) ->
// Darwin dev_t (major in top 8 bits, minor in low 24 bits).
int32_t dev_from_linux(uint64_t linux_dev) noexcept;

// Fill a Darwin 144-byte stat64 from a host stat view.
void darwin_stat64_from_host(const HostStat& in, DarwinStat64& out) noexcept;

}  // namespace cider::bridge::darwin
