// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: Darwin x86_64 ABI translation helpers.

#include "bridge/darwin/darwin_abi.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>

namespace cider::bridge::darwin {

int32_t darwin_errno_from_linux(int linux_errno) noexcept {
  // Direct XNU mapping of Linux errno values. Duplicate Linux aliases
  // (EWOULDBLOCK == EAGAIN, ENOTSUP == EOPNOTSUPP) are intentionally listed
  // only once.
  switch (linux_errno) {
    case 0:
      return 0;
    case EPERM:
      return kDarwinEPERM;
    case ENOENT:
      return kDarwinENOENT;
    case ESRCH:
      return kDarwinESRCH;
    case EINTR:
      return kDarwinEINTR;
    case EIO:
      return kDarwinEIO;
    case ENXIO:
      return kDarwinENXIO;
    case E2BIG:
      return kDarwinE2BIG;
    case ENOEXEC:
      return kDarwinENOEXEC;
    case EBADF:
      return kDarwinEBADF;
    case ECHILD:
      return kDarwinECHILD;
    case EDEADLK:
      return kDarwinEDEADLK;
    case ENOMEM:
      return kDarwinENOMEM;
    case EACCES:
      return kDarwinEACCES;
    case EFAULT:
      return kDarwinEFAULT;
    case ENOTBLK:
      return kDarwinENOTBLK;
    case EBUSY:
      return kDarwinEBUSY;
    case EEXIST:
      return kDarwinEEXIST;
    case EXDEV:
      return kDarwinEXDEV;
    case ENODEV:
      return kDarwinENODEV;
    case ENOTDIR:
      return kDarwinENOTDIR;
    case EISDIR:
      return kDarwinEISDIR;
    case EINVAL:
      return kDarwinEINVAL;
    case ENFILE:
      return kDarwinENFILE;
    case EMFILE:
      return kDarwinEMFILE;
    case ENOTTY:
      return kDarwinENOTTY;
    case ETXTBSY:
      return kDarwinETXTBSY;
    case EFBIG:
      return kDarwinEFBIG;
    case ENOSPC:
      return kDarwinENOSPC;
    case ESPIPE:
      return kDarwinESPIPE;
    case EROFS:
      return kDarwinEROFS;
    case EMLINK:
      return kDarwinEMLINK;
    case EPIPE:
      return kDarwinEPIPE;
    case EDOM:
      return kDarwinEDOM;
    case ERANGE:
      return kDarwinERANGE;
    case EAGAIN:
      return kDarwinEAGAIN;
    case EINPROGRESS:
      return kDarwinEINPROGRESS;
    case EALREADY:
      return kDarwinEALREADY;
    case ENOTSOCK:
      return kDarwinENOTSOCK;
    case EDESTADDRREQ:
      return kDarwinEDESTADDRREQ;
    case EMSGSIZE:
      return kDarwinEMSGSIZE;
    case EPROTOTYPE:
      return kDarwinEPROTOTYPE;
    case ENOPROTOOPT:
      return kDarwinENOPROTOOPT;
    case EPROTONOSUPPORT:
      return kDarwinEPROTONOSUPPORT;
    case ESOCKTNOSUPPORT:
      return kDarwinESOCKTNOSUPPORT;
    case EOPNOTSUPP:
      return kDarwinENOTSUP;
    case EPFNOSUPPORT:
      return kDarwinEPFNOSUPPORT;
    case EAFNOSUPPORT:
      return kDarwinEAFNOSUPPORT;
    case EADDRINUSE:
      return kDarwinEADDRINUSE;
    case EADDRNOTAVAIL:
      return kDarwinEADDRNOTAVAIL;
    case ENETDOWN:
      return kDarwinENETDOWN;
    case ENETUNREACH:
      return kDarwinENETUNREACH;
    case ENETRESET:
      return kDarwinENETRESET;
    case ECONNABORTED:
      return kDarwinECONNABORTED;
    case ECONNRESET:
      return kDarwinECONNRESET;
    case ENOBUFS:
      return kDarwinENOBUFS;
    case EISCONN:
      return kDarwinEISCONN;
    case ENOTCONN:
      return kDarwinENOTCONN;
    case ESHUTDOWN:
      return kDarwinESHUTDOWN;
    case ETOOMANYREFS:
      return kDarwinETOOMANYREFS;
    case ETIMEDOUT:
      return kDarwinETIMEDOUT;
    case ECONNREFUSED:
      return kDarwinECONNREFUSED;
    case ELOOP:
      return kDarwinELOOP;
    case ENAMETOOLONG:
      return kDarwinENAMETOOLONG;
    case EHOSTDOWN:
      return kDarwinEHOSTDOWN;
    case EHOSTUNREACH:
      return kDarwinEHOSTUNREACH;
    case ENOTEMPTY:
      return kDarwinENOTEMPTY;
    case EUSERS:
      return kDarwinEUSERS;
    case EDQUOT:
      return kDarwinEDQUOT;
    case ESTALE:
      return kDarwinESTALE;
    case EREMOTE:
      return kDarwinEREMOTE;
    case ENOLCK:
      return kDarwinENOLCK;
    case ENOSYS:
      return kDarwinENOSYS;
    case EOVERFLOW:
      return kDarwinEOVERFLOW;
    case ECANCELED:
      return kDarwinECANCELED;
    case EIDRM:
      return kDarwinEIDRM;
    case ENOMSG:
      return kDarwinENOMSG;
    case EILSEQ:
      return kDarwinEILSEQ;
    case ENODATA:
      return kDarwinENOATTR;
    case EBADMSG:
      return kDarwinEBADMSG;
    case EPROTO:
      return kDarwinEPROTO;
    case ETIME:
      return kDarwinETIME;
    case ENOTRECOVERABLE:
      return kDarwinENOTRECOVERABLE;
    case EOWNERDEAD:
      return kDarwinEOWNERDEAD;
    default:
      return kDarwinEIO;
  }
}

int32_t linux_errno_from_darwin(int32_t darwin_errno) noexcept {
  switch (darwin_errno) {
    case 0:
      return 0;
    case kDarwinEPERM:
      return EPERM;
    case kDarwinENOENT:
      return ENOENT;
    case kDarwinESRCH:
      return ESRCH;
    case kDarwinEINTR:
      return EINTR;
    case kDarwinEIO:
      return EIO;
    case kDarwinENXIO:
      return ENXIO;
    case kDarwinE2BIG:
      return E2BIG;
    case kDarwinENOEXEC:
      return ENOEXEC;
    case kDarwinEBADF:
      return EBADF;
    case kDarwinECHILD:
      return ECHILD;
    case kDarwinEDEADLK:
      return EDEADLK;
    case kDarwinENOMEM:
      return ENOMEM;
    case kDarwinEACCES:
      return EACCES;
    case kDarwinEFAULT:
      return EFAULT;
    case kDarwinENOTBLK:
      return ENOTBLK;
    case kDarwinEBUSY:
      return EBUSY;
    case kDarwinEEXIST:
      return EEXIST;
    case kDarwinEXDEV:
      return EXDEV;
    case kDarwinENODEV:
      return ENODEV;
    case kDarwinENOTDIR:
      return ENOTDIR;
    case kDarwinEISDIR:
      return EISDIR;
    case kDarwinEINVAL:
      return EINVAL;
    case kDarwinENFILE:
      return ENFILE;
    case kDarwinEMFILE:
      return EMFILE;
    case kDarwinENOTTY:
      return ENOTTY;
    case kDarwinETXTBSY:
      return ETXTBSY;
    case kDarwinEFBIG:
      return EFBIG;
    case kDarwinENOSPC:
      return ENOSPC;
    case kDarwinESPIPE:
      return ESPIPE;
    case kDarwinEROFS:
      return EROFS;
    case kDarwinEMLINK:
      return EMLINK;
    case kDarwinEPIPE:
      return EPIPE;
    case kDarwinEDOM:
      return EDOM;
    case kDarwinERANGE:
      return ERANGE;
    case kDarwinEAGAIN:
      return EAGAIN;
    case kDarwinEINPROGRESS:
      return EINPROGRESS;
    case kDarwinEALREADY:
      return EALREADY;
    case kDarwinENOTSOCK:
      return ENOTSOCK;
    case kDarwinEDESTADDRREQ:
      return EDESTADDRREQ;
    case kDarwinEMSGSIZE:
      return EMSGSIZE;
    case kDarwinEPROTOTYPE:
      return EPROTOTYPE;
    case kDarwinENOPROTOOPT:
      return ENOPROTOOPT;
    case kDarwinEPROTONOSUPPORT:
      return EPROTONOSUPPORT;
    case kDarwinESOCKTNOSUPPORT:
      return ESOCKTNOSUPPORT;
    case kDarwinENOTSUP:
    case kDarwinEOPNOTSUPP:
      return EOPNOTSUPP;
    case kDarwinEPFNOSUPPORT:
      return EPFNOSUPPORT;
    case kDarwinEAFNOSUPPORT:
      return EAFNOSUPPORT;
    case kDarwinEADDRINUSE:
      return EADDRINUSE;
    case kDarwinEADDRNOTAVAIL:
      return EADDRNOTAVAIL;
    case kDarwinENETDOWN:
      return ENETDOWN;
    case kDarwinENETUNREACH:
      return ENETUNREACH;
    case kDarwinENETRESET:
      return ENETRESET;
    case kDarwinECONNABORTED:
      return ECONNABORTED;
    case kDarwinECONNRESET:
      return ECONNRESET;
    case kDarwinENOBUFS:
      return ENOBUFS;
    case kDarwinEISCONN:
      return EISCONN;
    case kDarwinENOTCONN:
      return ENOTCONN;
    case kDarwinESHUTDOWN:
      return ESHUTDOWN;
    case kDarwinETOOMANYREFS:
      return ETOOMANYREFS;
    case kDarwinETIMEDOUT:
      return ETIMEDOUT;
    case kDarwinECONNREFUSED:
      return ECONNREFUSED;
    case kDarwinELOOP:
      return ELOOP;
    case kDarwinENAMETOOLONG:
      return ENAMETOOLONG;
    case kDarwinEHOSTDOWN:
      return EHOSTDOWN;
    case kDarwinEHOSTUNREACH:
      return EHOSTUNREACH;
    case kDarwinENOTEMPTY:
      return ENOTEMPTY;
    case kDarwinEUSERS:
      return EUSERS;
    case kDarwinEDQUOT:
      return EDQUOT;
    case kDarwinESTALE:
      return ESTALE;
    case kDarwinEREMOTE:
      return EREMOTE;
    case kDarwinENOLCK:
      return ENOLCK;
    case kDarwinENOSYS:
      return ENOSYS;
    case kDarwinEOVERFLOW:
      return EOVERFLOW;
    case kDarwinECANCELED:
      return ECANCELED;
    case kDarwinEIDRM:
      return EIDRM;
    case kDarwinENOMSG:
      return ENOMSG;
    case kDarwinEILSEQ:
      return EILSEQ;
    case kDarwinENOATTR:
    case kDarwinENODATA:
      return ENODATA;
    case kDarwinEBADMSG:
      return EBADMSG;
    case kDarwinEPROTO:
      return EPROTO;
    case kDarwinETIME:
      return ETIME;
    case kDarwinENOTRECOVERABLE:
      return ENOTRECOVERABLE;
    case kDarwinEOWNERDEAD:
      return EOWNERDEAD;
    default:
      return EIO;
  }
}

int32_t darwin_open_flags_to_linux(int32_t darwin_flags) noexcept {
  int linux_flags = darwin_flags & kDarwinO_ACCMODE;
  if ((darwin_flags & kDarwinO_NONBLOCK) != 0) {
    linux_flags |= O_NONBLOCK;
  }
  if ((darwin_flags & kDarwinO_APPEND) != 0) {
    linux_flags |= O_APPEND;
  }
#ifdef O_ASYNC
  if ((darwin_flags & kDarwinO_ASYNC) != 0) {
    linux_flags |= O_ASYNC;
  }
#endif
  if ((darwin_flags & (kDarwinO_NOFOLLOW | kDarwinO_SYMLINK |
                       kDarwinO_NOFOLLOW_ANY)) != 0) {
    linux_flags |= O_NOFOLLOW;
  }
  if ((darwin_flags & kDarwinO_CREAT) != 0) {
    linux_flags |= O_CREAT;
  }
  if ((darwin_flags & kDarwinO_TRUNC) != 0) {
    linux_flags |= O_TRUNC;
  }
  if ((darwin_flags & kDarwinO_EXCL) != 0) {
    linux_flags |= O_EXCL;
  }
  if ((darwin_flags & kDarwinO_NOCTTY) != 0) {
    linux_flags |= O_NOCTTY;
  }
#ifdef O_DIRECTORY
  if ((darwin_flags & kDarwinO_DIRECTORY) != 0) {
    linux_flags |= O_DIRECTORY;
  }
#endif
#ifdef O_DSYNC
  if ((darwin_flags & kDarwinO_DSYNC) != 0) {
    linux_flags |= O_DSYNC;
  }
#endif
  if ((darwin_flags & kDarwinO_CLOEXEC) != 0) {
    linux_flags |= O_CLOEXEC;
  }
  return linux_flags;
}

int32_t darwin_open_flags_from_linux(int32_t linux_flags) noexcept {
  int32_t darwin_flags = linux_flags & kDarwinO_ACCMODE;
#ifdef O_NONBLOCK
  if ((linux_flags & O_NONBLOCK) != 0) {
    darwin_flags |= kDarwinO_NONBLOCK;
  }
#endif
#ifdef O_APPEND
  if ((linux_flags & O_APPEND) != 0) {
    darwin_flags |= kDarwinO_APPEND;
  }
#endif
#ifdef O_ASYNC
  if ((linux_flags & O_ASYNC) != 0) {
    darwin_flags |= kDarwinO_ASYNC;
  }
#endif
#ifdef O_DSYNC
  if ((linux_flags & O_DSYNC) != 0) {
    darwin_flags |= kDarwinO_DSYNC;
  }
#endif
  if ((linux_flags & O_CLOEXEC) != 0) {
    darwin_flags |= kDarwinO_CLOEXEC;
  }
  return darwin_flags;
}

int32_t dev_from_linux(uint64_t linux_dev) noexcept {
  // Linux: major in bits 8..19, minor in bits 0..7 and 20..31.
  const uint32_t major = static_cast<uint32_t>((linux_dev >> 8) & 0xfffu);
  const uint32_t minor = static_cast<uint32_t>(
      (linux_dev & 0xffu) | ((linux_dev >> 12) & 0xfff00u));
  // Darwin keeps 8 bits of major and 24 bits of minor.
  return static_cast<int32_t>(((major & 0xffu) << 24) | (minor & 0xffffffu));
}

void darwin_stat64_from_host(const HostStat& in, DarwinStat64& out) noexcept {
  out = DarwinStat64{};
  out.dev = dev_from_linux(in.dev);
  out.mode = static_cast<uint16_t>(in.mode);
  out.nlink = static_cast<uint16_t>(in.nlink);
  out.ino = in.ino;
  out.uid = in.uid;
  out.gid = in.gid;
  out.rdev = dev_from_linux(in.rdev);
  out.atime = DarwinTimespec{in.atime_sec, in.atime_nsec};
  out.mtime = DarwinTimespec{in.mtime_sec, in.mtime_nsec};
  out.ctime = DarwinTimespec{in.ctime_sec, in.ctime_nsec};
  out.birthtime = in.has_birthtime
                      ? DarwinTimespec{in.birthtime_sec, in.birthtime_nsec}
                      : out.ctime;
  out.size = in.size;
  out.blocks = in.blocks;
  out.blksize = in.blksize;
  out.flags = in.flags;
}

}  // namespace cider::bridge::darwin
