// SPDX-License-Identifier: GPL-3.0-or-later
#include "guest_vfs.h"
#include "darwin.h"
#include "bsd_fd.h"
#include "host_result.h"

#include <algorithm>
#include <cstdlib>
#include <cerrno>
#include <memory>
#include <string_view>
#include <optional>
#include <unordered_map>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <sched.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace cider::upstream::bsd {
namespace d = idroid::darwin;
namespace {
int host_error() { return d::err(errno); }
constexpr uint32_t kOpenLocks = d::O_EXLOCK_ | d::O_SHLOCK_;
constexpr uint32_t kResolveBeneath = 0x1000, kUnique = 0x2000;
constexpr int kNotCapable = 107;  // Darwin ENOTCAPABLE (namei constraints)
constexpr uint32_t kNoUnlink = 0x00100000;  // SF_NOUNLINK

// Linux counts '.' and subdirectories' '..' in st_nlink. These aren't
// additional names for the directory in XNU's vnode_hasmultipath sense.
bool multiple_names(const struct stat& st) {
  return !S_ISDIR(st.st_mode) && st.st_nlink > 1;
}

// Linux close() on even a failed tentative open drops the calling file
// table's POSIX record locks on that inode. As in ikernel's locked_open,
// take the flock in a private table and transfer only a successful open
// description. No guest thread or process is created. The caller truncates
// only after descriptor delivery and the view's inode checks have succeeded.
int locked_open(OwnedFd& out, int dir, const char* name, open_how how, uint32_t flags) {
  int pair[2];
  if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair)) return host_error();
  OwnedFd receiver(pair[0]), sender(pair[1]);
  how.flags &= ~uint64_t(O_TRUNC);
  int op = flags & d::O_EXLOCK_ ? LOCK_EX : LOCK_SH;
  if (flags & d::O_NONBLOCK_) op |= LOCK_NB;
  struct Request {
    int dir, sender, op;
    const char* name;
    open_how how;
    int error;
  } request{dir, sender.get(), op, name, how, 0};
  auto acquire = [](void* opaque) -> void* {
    auto& r = *static_cast<Request*>(opaque);
    if (::unshare(CLONE_FILES)) {
      r.error = host_error();
      return nullptr;
    }
    OwnedFd file(static_cast<int>(::syscall(SYS_openat2, r.dir, r.name, &r.how, sizeof r.how)));
    if (file.get() < 0 || ::flock(file.get(), r.op)) {
      r.error = host_error();
      return nullptr;
    }
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    msghdr msg{};
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    auto* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    const int fd = file.get();
    std::memcpy(CMSG_DATA(c), &fd, sizeof fd);
    if (::sendmsg(r.sender, &msg, MSG_NOSIGNAL) < 0) r.error = host_error();
    return nullptr;
  };
  pthread_t worker;
  if (int e = ::pthread_create(&worker, nullptr, acquire, &request)) return d::err(e);
  ::pthread_join(worker, nullptr);
  if (request.error) return request.error;
  alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
  msghdr msg{};
  msg.msg_control = control;
  msg.msg_controllen = sizeof control;
  if (::recvmsg(receiver.get(), &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) < 0) return host_error();
  if (msg.msg_flags & MSG_CTRUNC) return d::EMFILE_;
  int fd;
  std::memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof fd);
  out.reset(fd);
  return 0;
}

int open_file(OwnedFd& file, int dir, const char* name, int host_flags,
              uint32_t flags, mode_t mode = 0) {
  if (flags & kOpenLocks) {
    open_how how{};
    how.flags = host_flags;
    how.mode = mode;
    return locked_open(file, dir, name, how, flags);
  }
  file.reset(::openat(dir, name, host_flags, mode));
  return file.get() < 0 ? host_error() : 0;
}
// RESOLVE_BENEATH must apply to the actual open (including O_CREAT), not a
// preflight check on the spelling of the path or on a different inode.
int scoped_open(OwnedFd& file, int base, const char* name, int host_flags,
                uint32_t flags, mode_t mode = 0) {
  if (base < 0) return d::ENOENT_;
  open_how how{};
  how.flags = host_flags | O_CLOEXEC;
  how.mode = mode;
  how.resolve = RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV |
      ((flags & kResolveBeneath) ? RESOLVE_BENEATH : RESOLVE_IN_ROOT);
  if (flags & d::O_NOFOLLOW_ANY_) how.resolve |= RESOLVE_NO_SYMLINKS;
  int error = 0;
  if (flags & kOpenLocks) {
    error = locked_open(file, base, name, how, flags);
  } else {
    file.reset(static_cast<int>(::syscall(SYS_openat2, base, name, &how, sizeof how)));
    if (file.get() < 0) error = host_error();
  }
  return (flags & kResolveBeneath) && error == d::EXDEV_ ? kNotCapable : error;
}
int pinned_access(int fd, int mode, bool effective) {
  return ::syscall(SYS_faccessat2, fd, "", mode,
                   AT_EMPTY_PATH | (effective ? AT_EACCESS : 0)) < 0 ? host_error() : 0;
}
Result host_result(int64_t n) {
  return cider::upstream::bsd_abi::host_result_as<Result>(n);
}
std::string procfd(int fd) { return "/proc/self/fd/" + std::to_string(fd); }
int fdname(int fd, std::string& out) {
  char buf[4096];
  ssize_t n = ::readlink(procfd(fd).c_str(), buf, sizeof(buf));
  if (n < 0) return host_error();
  if (n == sizeof(buf)) return d::ENAMETOOLONG_;
  out.assign(buf, n);
  return 0;
}

// Darwin sys/xattr.h options. Only the bits that affect host translation or
// lookup restrictions are acted on; other documented hints are ignored.
constexpr uint64_t kXattrNoFollow = 0x1;
constexpr uint64_t kXattrCreate = 0x2;
constexpr uint64_t kXattrReplace = 0x4;
constexpr uint64_t kXattrNoFollowAny = 0x40;
constexpr uint64_t kXattrResolveBeneath = 0x80;

int xattr_host_name(const std::string& guest_name, std::string& host_name) {
  // Private guest metadata must not be writable through Darwin setxattr.
  if (guest_name.starts_with("idroid.")) return d::EPERM_;
  if (guest_name.size() + 5 >= 256) return d::ENAMETOOLONG_;
  host_name.clear();
  host_name.reserve(guest_name.size() + 5);
  host_name.append("user.");
  host_name.append(guest_name);
  return 0;
}
int xattr_host_flags(uint64_t options, int& host_flags) {
  host_flags = 0;
  if ((options & (kXattrCreate | kXattrReplace)) == (kXattrCreate | kXattrReplace))
    return d::EINVAL_;
  if (options & kXattrCreate) host_flags = XATTR_CREATE;
  else if (options & kXattrReplace) host_flags = XATTR_REPLACE;
  return 0;
}
int xattr_missing_error(int linux_error) {
  if (linux_error == ENODATA || linux_error == ENOTSUP || linux_error == EOPNOTSUPP)
    return d::ENOATTR_;
  return d::err(linux_error);
}
int xattr_set_error(int linux_error, int host_flags) {
  if (linux_error == ENODATA) return d::ENOATTR_;
  // Filesystems without user xattrs accept a plain set as XNU does.
  if (!host_flags && (linux_error == ENOTSUP || linux_error == EOPNOTSUPP)) return 0;
  return d::err(linux_error);
}
// Read and filter the host list into guest-visible NUL-terminated names.
// Host-only namespaces and private metadata are omitted, and the "user."
// prefix is removed, matching kernel/bsd_fs.cpp's listxattr behavior.
int xattr_list(const std::string& host_path, std::string& names, int& linux_error) {
  names.clear();
  for (int attempt = 0; attempt < 4; ++attempt) {
    errno = 0;
    const ssize_t need = ::listxattr(host_path.c_str(), nullptr, 0);
    if (need < 0) { linux_error = errno; return -1; }
    if (need == 0) { linux_error = 0; return 0; }
    std::string raw(static_cast<size_t>(need), '\0');
    const ssize_t got = ::listxattr(host_path.c_str(), raw.data(), raw.size());
    if (got < 0) {
      if (errno == ERANGE) continue;
      linux_error = errno;
      return -1;
    }
    raw.resize(static_cast<size_t>(got));
    for (size_t pos = 0; pos < raw.size();) {
      const size_t end = raw.find('\0', pos);
      if (end == std::string::npos) break;
      const std::string_view name(raw.data() + pos, end - pos);
      if (name.starts_with("user.") && !name.starts_with("user.idroid.")) {
        names.append(name.data() + 5, name.size() - 5);
        names.push_back('\0');
      }
      pos = end + 1;
    }
    linux_error = 0;
    return 0;
  }
  linux_error = ERANGE;
  return -1;
}
}  // namespace

OwnedFd::~OwnedFd() { reset(); }
void OwnedFd::reset(int fd) {
  if (fd_ >= 0) ::close(fd_);
  fd_ = fd;
}

// Inspired by x86sim/iDroid ddf792f2, bsd_fs.cpp (#45/#46). Here bulk
// enumeration already has each item's stat and its guest name. Index those
// pairs directly, without reopening and scanning a large directory on a miss.
// Like slots_, this belongs to the serialized guest VFS. No global lock or
// open directory stream is inherited by a fork child. Two bounded generations
// avoid evicting a whole listing at a single capacity boundary.
struct Vfs::ListedPaths {
  struct Key {
    uint32_t dev;
    uint64_t ino;
    bool operator==(const Key&) const = default;
  };
  struct Hash {
    size_t operator()(Key key) const noexcept {
      return std::hash<uint64_t>{}(key.ino ^ (uint64_t{key.dev} << 32));
    }
  };
  using Index = std::unordered_map<Key, std::string, Hash>;
  Index recent, previous;
  void remember(uint32_t dev, uint64_t ino, const std::string& path) {
    if (recent.size() >= 8192) {
      previous.clear();
      previous.swap(recent);
    }
    recent.insert_or_assign(Key{dev, ino}, path);
  }
};

Vfs::Vfs() = default;
Vfs::~Vfs() = default;

bool Vfs::init(int root, std::string& error) {
  if (root != AT_FDCWD) {
    struct stat sb{};
    if (::fstat(root, &sb) || !S_ISDIR(sb.st_mode)) {
      error = "UnRosetta2 root fd is not an open directory";
      return false;
    }
  }
  listed_paths_.reset();
  root_ = root;
  writable_root_ = false;
  driver_hash_type_ = 0;
  for (int i = 0; i < 3; ++i) {
    int fd = ::fcntl(i, F_DUPFD_CLOEXEC, 3);
    if (fd < 0 && errno == EBADF) continue;  // host started with a closed stream
    if (fd < 0) { error = std::strerror(errno); return false; }
    claim_slot(i, fd, i ? Kind::Output : Kind::Input,
               i ? d::O_WRONLY_ : d::O_RDONLY_, false, false, false);
  }
  return true;
}

void Vfs::claim_slot(int slot, int host_fd, Kind kind, uint32_t flags,
                     bool is_socket, bool writable, bool tmp) {
  auto& s = slots_[slot];
  s.fd.reset(host_fd);
  s.kind = kind;
  s.writable_view = writable;
  s.tmp_backed = tmp;
  s.opened(flags);
  s.socket = is_socket;
  s.file_id = new_file_id();
  s.socket_addr.clear();
  s.socket_bound_host.clear();
}


namespace {
bool contains_path(std::string_view parent, std::string_view child) {
  return parent == child || (parent == "/" && child.starts_with('/')) ||
      (child.size() > parent.size() && child.starts_with(parent) &&
       child[parent.size()] == '/');
}
bool no_parent_component(std::string_view suffix) {
  for (size_t first = 0; first <= suffix.size();) {
    size_t end = suffix.find('/', first);
    if (end == std::string_view::npos) end = suffix.size();
    if (suffix.substr(first, end - first) == "..") return false;
    if (end == suffix.size()) break;
    first = end + 1;
  }
  return true;
}
bool safe_tmp_inode(const struct stat& st) {
  return st.st_uid == ::geteuid() &&
      (S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && st.st_nlink == 1));
}

// O_SEARCH and name lookups use O_PATH. Follow only our own procfd, not a
// second lookup of the guest pathname. The shared Darwin helpers encode the
// same inode metadata for aliases, other guest processes and later opens.
constexpr uint32_t kOwnerAttrs = 0x18000, kFlagsAttr = 0x40000;
uint32_t guest_metadata(int fd, struct stat& st, uint32_t attrs = kOwnerAttrs | kFlagsAttr) {
  if (!(attrs & (kOwnerAttrs | kFlagsAttr)) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)))
    return 0;
  const auto pinned = procfd(fd);
  if (attrs & kOwnerAttrs) d::apply_guest_mode(st, pinned.c_str(), -1, true, true, false);
  return attrs & kFlagsAttr ? d::get_guest_flags(pinned.c_str(), -1) : 0;
}

int change_flags(int fd, uint32_t flags, uint32_t uid, bool tmp) {
  struct stat st{};
  if (::fstat(fd, &st)) return host_error();
  if (tmp && !safe_tmp_inode(st)) return d::EACCES_;
  if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return d::ENOTSUP_;
  if (d::is_read_only_fd(fd)) return d::EROFS_;
  const auto pinned = procfd(fd);
  uint32_t old = 0;
  if (int e = d::read_guest_flags(pinned.c_str(), -1, true, &old, nullptr)) return e;
  // sys/stat.h: UF_COMPRESSED is protected (only CAS_BSDFLAGS can change
  // it). Don't claim immutable or append-only semantics by storing a bit.
  // Rootless uses UF_DATAVAULT as guest metadata alongside the storage
  // class; authorization of accesses is separate, not a host inode flag.
  constexpr uint32_t compressed = 0x20, data_vault = 0x80, known = 0x009f80ef;
  constexpr uint32_t supported = 0x1 | data_vault | 0x8000 | 0x10000 | kNoUnlink;
  flags = (flags & ~compressed) | (old & compressed);
  const uint32_t changed = flags ^ old;
  if (changed & ~known) return d::EINVAL_;
  if (uid) {
    d::apply_guest_mode(st, pinned.c_str(), -1, true, true, false);
    if (uid != st.st_uid || (changed & (0xffff0000 | data_vault))) return d::EPERM_;
  }
  if (changed & ~supported) return d::ENOTSUP_;
  if (!changed) return 0;
  if (int e = d::set_guest_flags(pinned.c_str(), -1, flags)) return e;
  // Some host filesystems silently lack user xattrs in the legacy helper.
  uint32_t saved = 0;
  if (int e = d::read_guest_flags(pinned.c_str(), -1, true, &saved, nullptr)) return e;
  return saved == flags ? 0 : d::ENOTSUP_;
}

// Both unlink and rename operate on the final link itself. Never traverse
// that link to read a target's flags (it might point outside the view).
int removal_target(int parent, const std::string& leaf, bool tmp, struct stat& st) {
  OwnedFd node(::openat(parent, leaf.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
  if (node.get() < 0 || ::fstat(node.get(), &st)) return host_error();
  if (tmp && !safe_tmp_inode(st)) return d::EACCES_;
  if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) return 0;
  uint32_t flags = 0;
  if (int e = d::read_guest_flags(nullptr, node.get(), true, &flags, nullptr, true)) return e;
  return (flags & (kNoUnlink | 0x00060006u /* immutable or append-only */)) ? d::EPERM_ : 0;
}

// macOS presents one joined System/Data tree. Mount points and firmlinks keep
// distinct volume identities (fsid), and CarbonCore's FileIDTree aborts when
// two mounts report the same device id. Match the SSV Mac mount table used by
// the x86 kernel (kernel/bsd_fs.cpp) without claiming host filesystem IDs.
struct GuestMount {
  const char* on;
  const char* type;
  const char* from;
  uint32_t flags;
  int32_t fsid;
};
constexpr GuestMount kGuestMounts[] = {
    {"/", "apfs", "/dev/disk0s1s1",
     0x1000 | 0x4000 | 0x8000 | 0x800000, bsd_abi::kRootFsid},
    {"/dev", "devfs", "devfs", 0x1000 | 0x100000, 0x2000002},
    {"/System/Volumes/Data", "apfs", "/dev/disk0s1s2",
     0x8 | 0x10 | 0x1000 | 0x8000 | 0x100000 | 0x800000, 0x1000002},
    {"/System/Volumes/Preboot", "apfs", "/dev/disk0s1s3",
     0x8 | 0x10 | 0x1000 | 0x8000 | 0x100000 | 0x800000, 0x1000003},
    {"/System/Cryptexes/OS", "apfs", "/dev/disk0s1s3",
     0x1 | 0x8 | 0x10 | 0x1000 | 0x8000 | 0x100000, 0x1000004},
    {"/System/Volumes/Hardware", "apfs", "/dev/disk0s2s3",
     0x8 | 0x10 | 0x1000 | 0x8000 | 0x100000 | 0x800000, 0x1000005},
};
constexpr const GuestMount& kRootGuestMount = kGuestMounts[0];
constexpr const GuestMount& kDataGuestMount = kGuestMounts[2];

const GuestMount* firmlink_mount_of(const std::string& guest) {
  for (const char* root : {"/Users", "/private", "/Applications", "/Library", "/opt"}) {
    const size_t len = std::strlen(root);
    if (guest == root ||
        (guest.size() > len && guest.compare(0, len, root) == 0 && guest[len] == '/'))
      return &kDataGuestMount;
  }
  return nullptr;
}
const GuestMount& mount_of(const std::string& guest) {
  if (const GuestMount* m = firmlink_mount_of(guest)) return *m;
  const GuestMount* best = &kRootGuestMount;
  size_t best_len = 1;
  for (const GuestMount& m : kGuestMounts) {
    const size_t n = std::strlen(m.on);
    if (n > best_len && guest.size() >= n && guest.compare(0, n, m.on) == 0 &&
        (guest.size() == n || guest[n] == '/')) {
      best = &m;
      best_len = n;
    }
  }
  return *best;
}
const GuestMount& identity_mount_of(const std::string& guest) {
  if (firmlink_mount_of(guest)) return kRootGuestMount;
  return mount_of(guest);
}
}

int Vfs::launchd_view(const std::string& path, std::string& host) const {
  if (!sandbox_view_root_.empty() &&
      path == "/System/Library/Sandbox/Profiles/com.apple.opendirectoryd.sb") {
    host = sandbox_view_root_ + path;
    return 1;
  }
  if (launchd_view_root_.empty()) return 0;
  constexpr std::string_view kSuffix = "/LaunchDaemons";
  const size_t pos = path.rfind(kSuffix);
  if (pos != std::string::npos &&
      (pos + kSuffix.size() == path.size() ||
       path[pos + kSuffix.size()] == '/')) {
    const std::string_view tail(path.data() + pos, path.size() - pos);
    host = launchd_view_root_ + "/System/Library/LaunchDaemons" +
           std::string(tail.substr(strlen("/LaunchDaemons")));
    return 1;
  }
  return 0;
}

bool Vfs::enable_launchd_profile(std::string& error) {
  if (root_ < 0) { error = "launchd profile requires a guest root"; return false; }
  if (!launchd_view_root_.empty()) { error.clear(); return true; }
  const char* tmpdir_env = std::getenv("TMPDIR");
  const std::string tmpdir = (tmpdir_env && *tmpdir_env) ? tmpdir_env : "/tmp";
  std::string template_path = tmpdir + "/cider-launchd-view-XXXXXX";
  char* made = ::mkdtemp(template_path.data());
  if (!made) { error = std::string("mkdtemp: ") + std::strerror(errno); return false; }
  const std::string root = made;
  auto mkdirs = [&](const std::string& path) -> bool {
    std::string cur;
    for (char c : path) {
      cur.push_back(c);
      if (c == '/' && cur.size() > 1 && ::mkdir(cur.c_str(), 0755) && errno != EEXIST)
        return false;
    }
    if (!path.empty() && ::mkdir(path.c_str(), 0755) && errno != EEXIST) return false;
    return true;
  };
  const std::string dir = root + "/System/Library/LaunchDaemons";
  if (!mkdirs(dir)) { error = "create launchd view: " + std::string(std::strerror(errno)); return false; }
  if (!mkdirs(root + "/System/Library/xpc")) {
    error = "create launchd xpc view: " + std::string(std::strerror(errno)); return false;
  }
  {
    const int invalid = ::open((root + "/System/Library/xpc/launchd.plist").c_str(),
                               O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (invalid < 0) { error = "create invalid registry view"; return false; }
    static constexpr char kInvalid[] = "invalid";
    (void)::write(invalid, kInvalid, sizeof kInvalid - 1);
    ::close(invalid);
  }
  static constexpr const char* kJobs[] = {
      "com.apple.notifyd.plist", "com.apple.configd.plist",
      "com.apple.opendirectoryd.plist"};
  for (const char* name : kJobs) {
    const std::string rel = std::string("System/Library/LaunchDaemons/") + name;
    const int src = ::openat(root_, rel.c_str(), O_RDONLY | O_CLOEXEC);
    if (src < 0) { error = std::string("open ") + rel + ": " + std::strerror(errno); return false; }
    struct stat st{};
    if (::fstat(src, &st) || !S_ISREG(st.st_mode)) {
      ::close(src); error = std::string("invalid job ") + rel; return false;
    }
    std::string data(static_cast<size_t>(st.st_size), '\0');
    size_t got = 0;
    while (got < data.size()) {
      ssize_t n = ::read(src, data.data() + got, data.size() - got);
      if (n <= 0) { ::close(src); error = std::string("read ") + rel; return false; }
      got += static_cast<size_t>(n);
    }
    ::close(src);
    if (std::strcmp(name, "com.apple.notifyd.plist") == 0 &&
        data.find("RunAtLoad") == std::string::npos) {
      const size_t close_dict = data.rfind("</dict>");
      if (close_dict != std::string::npos)
        data.insert(close_dict, "<key>RunAtLoad</key>\n\t<true/>\n\t");
    }
    const std::string dst = dir + "/" + name;
    const int out = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (out < 0) { error = std::string("create ") + dst + ": " + std::strerror(errno); return false; }
    size_t put = 0;
    while (put < data.size()) {
      ssize_t n = ::write(out, data.data() + put, data.size() - put);
      if (n <= 0) { ::close(out); error = std::string("write ") + dst; return false; }
      put += static_cast<size_t>(n);
    }
    ::close(out);
  }
  launchd_view_root_ = root;
  error.clear();
  return true;
}

bool Vfs::enable_sandbox_profile(std::string& error) {
  if (root_ < 0) { error = "sandbox profile requires a guest root"; return false; }
  if (!sandbox_view_root_.empty()) { error.clear(); return true; }
  const char* tmpdir_env = std::getenv("TMPDIR");
  const std::string tmpdir = (tmpdir_env && *tmpdir_env) ? tmpdir_env : "/tmp";
  std::string template_path = tmpdir + "/cider-sandbox-view-XXXXXX";
  char* made = ::mkdtemp(template_path.data());
  if (!made) { error = std::string("mkdtemp: ") + std::strerror(errno); return false; }
  const std::string root = made;
  auto mkdirs = [&](const std::string& path) -> bool {
    std::string cur;
    for (char c : path) {
      cur.push_back(c);
      if (c == '/' && cur.size() > 1 && ::mkdir(cur.c_str(), 0755) && errno != EEXIST)
        return false;
    }
    if (!path.empty() && ::mkdir(path.c_str(), 0755) && errno != EEXIST) return false;
    return true;
  };
  const std::string dir = root + "/System/Library/Sandbox/Profiles";
  if (!mkdirs(dir)) { error = "create sandbox view: " + std::string(std::strerror(errno)); return false; }
  static constexpr char kProfile[] =
      "(version 1)\n"
      "(deny default)\n"
      "(import \"system.sb\")\n"
      "(allow network*)\n";
  const std::string dst = dir + "/com.apple.opendirectoryd.sb";
  const int out = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  if (out < 0) { error = "create sandbox profile: " + std::string(std::strerror(errno)); return false; }
  if (::write(out, kProfile, sizeof kProfile - 1) != static_cast<ssize_t>(sizeof kProfile - 1)) {
    ::close(out); error = "write sandbox profile"; return false;
  }
  ::close(out);
  sandbox_view_root_ = root;
  error.clear();
  return true;
}

bool Vfs::enable_writable_root(std::string& error) {
  if (root_ < 0) {
    error = "writable root requires a dynamic guest root";
    return false;
  }
  struct stat st{};
  if (::fstat(root_, &st) || !S_ISDIR(st.st_mode)) {
    error = "writable root is not an open directory";
    return false;
  }
  std::string root_path;
  if (int e = fdname(root_, root_path)) {
    error = std::strerror(e);
    return false;
  }
  if (root_path.empty() || root_path[0] != '/' || root_path.ends_with(" (deleted)") ||
      root_path == "/") {
    error = "writable root must be a distinct mounted view";
    return false;
  }
  writable_root_ = true;
  error.clear();
  return true;
}

bool Vfs::enable_writable_tmp(int private_dir, std::string& error) {
  if (tmp_.get() >= 0 || root_ < 0) {
    error = "writable temporary view requires a dynamic, previously read-only root";
    return false;
  }
  struct stat st{}, root_st{};
  std::string root_path, tmp_path;
  if (::fstat(root_, &root_st) || ::fstat(private_dir, &st) || !S_ISDIR(st.st_mode) ||
      st.st_uid != ::geteuid() || (st.st_mode & 07777) != 0700 ||
      fdname(root_, root_path) || fdname(private_dir, tmp_path) ||
      root_path.empty() || tmp_path.empty() || root_path[0] != '/' || tmp_path[0] != '/' ||
      root_path.ends_with(" (deleted)") || tmp_path.ends_with(" (deleted)") ||
      contains_path(root_path, tmp_path) || contains_path(tmp_path, root_path) ||
      (root_st.st_dev == st.st_dev && root_st.st_ino == st.st_ino)) {
    error = "temporary view must be a distinct, owned 0700 directory";
    return false;
  }
  // The trusted host integration supplies a freshly created, empty private
  // directory (not a bind alias of guest material). We never populate it
  // from the source root and never accept an arbitrary guest path as a root.
  int scan = ::open(procfd(private_dir).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (scan < 0) { error = std::strerror(errno); return false; }
  DIR* stream = ::fdopendir(scan);
  if (!stream) { ::close(scan); error = std::strerror(errno); return false; }
  bool empty = true;
  errno = 0;
  for (dirent* e; (e = ::readdir(stream)) != nullptr;) {
    if (std::strcmp(e->d_name, ".") && std::strcmp(e->d_name, "..")) {
      empty = false;
      break;
    }
  }
  if (errno) empty = false;
  ::closedir(stream);
  if (!empty) { error = "temporary view must start empty"; return false; }
  int copy = ::fcntl(private_dir, F_DUPFD_CLOEXEC, 3);
  if (copy < 0) { error = std::strerror(errno); return false; }
  tmp_.reset(copy);
  error.clear();
  return true;
}

const char* Vfs::tmp_suffix(const std::string& path) const {
  if (tmp_.get() < 0) return nullptr;
  for (std::string_view prefix : {std::string_view("/tmp"), std::string_view("/private/tmp")}) {
    if (path == prefix) return "/";
    if (path.size() > prefix.size() && path.starts_with(prefix) && path[prefix.size()] == '/')
      return path.c_str() + prefix.size();
  }
  return nullptr;
}

bool Vfs::tmp_still_isolated() const {
  if (tmp_.get() < 0 || root_ < 0) return false;
  std::string root, view;
  struct stat st{};
  if (::fstat(tmp_.get(), &st) || st.st_uid != ::geteuid() ||
      (st.st_mode & 07777) != 0700 || !S_ISDIR(st.st_mode)) return false;
  if (fdname(root_, root) || fdname(tmp_.get(), view) || root.empty() || view.empty() ||
      root[0] != '/' || view[0] != '/' || root.ends_with(" (deleted)") ||
      view.ends_with(" (deleted)")) return false;
  return !contains_path(root, view) && !contains_path(view, root);
}
int Vfs::tmp_parent(const std::string& path, OwnedFd& parent, std::string& name) const {
  const char* suffix = tmp_suffix(path);
  if (!suffix) return d::EROFS_;
  if (!no_parent_component(suffix) || !tmp_still_isolated()) return d::EACCES_;
  std::string rel = suffix;
  while (!rel.empty() && rel.back() == '/') rel.pop_back();
  const size_t slash = rel.rfind('/');
  if (rel.empty() || slash == std::string::npos) return d::EACCES_;
  name = rel.substr(slash + 1);
  if (name.empty() || name == "." || name == "..") return d::EACCES_;
  const std::string dir = slash ? rel.substr(0, slash) : "/";
  open_how how{};
  how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
  how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS;
  parent.reset(static_cast<int>(::syscall(SYS_openat2, tmp_.get(), dir.c_str(),
                                            &how, sizeof(how))));
  if (parent.get() < 0) return host_error();
  struct stat st{};
  if (::fstat(parent.get(), &st)) return host_error();
  return safe_tmp_inode(st) ? 0 : d::EACCES_;
}

int Vfs::root_parent(const std::string& path, OwnedFd& parent, std::string& name,
                     bool no_symlinks) const {
  if (!writable_root_ || root_ < 0) return d::EROFS_;
  if (path.empty() || path[0] != '/' || path == "/") return d::EACCES_;
  std::string trimmed = path;
  while (trimmed.size() > 1 && trimmed.back() == '/') trimmed.pop_back();
  if (trimmed == "/") return d::EACCES_;
  const size_t slash = trimmed.rfind('/');
  name = slash == std::string::npos ? trimmed : trimmed.substr(slash + 1);
  if (name.empty() || name == "." || name == "..") return d::EACCES_;
  const std::string dir = slash == 0 ? "/" : trimmed.substr(0, slash);
  open_how how{};
  how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
  how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
  if (no_symlinks) how.resolve |= RESOLVE_NO_SYMLINKS;
  parent.reset(static_cast<int>(::syscall(SYS_openat2, root_, dir.c_str(), &how,
                                          sizeof(how))));
  if (parent.get() < 0) return host_error();
  struct stat st{};
  if (::fstat(parent.get(), &st)) return host_error();
  return S_ISDIR(st.st_mode) ? 0 : d::ENOTDIR_;
}

Result Vfs::open_root_writable(int base, const std::string& path, uint32_t flags,
                               uint32_t permissions, int slot) {
  if (!writable_root_) return {.err = d::EROFS_};
  const uint32_t mode = flags & d::O_ACCMODE_;
  if ((flags & d::O_TRUNC_) && mode == d::O_RDONLY_) return {.err = d::EINVAL_};
  if (path.ends_with('/') && !(flags & d::O_DIRECTORY_)) return {.err = d::ENOTDIR_};
  // O_UNIQUE must fail without truncating an existing multiply linked file.
  const bool defer_truncate = (flags & d::O_TRUNC_) && (flags & (kOpenLocks | kUnique));
  const int host_flags = d::open_flags_to_linux(defer_truncate ? flags & ~d::O_TRUNC_ : flags) | O_NOCTTY;
  const mode_t create_mode = flags & d::O_CREAT_ ? (permissions & 0777) & ~umask_ : 0;
  OwnedFd file;
  if (int e = scoped_open(file, base, path.c_str(), host_flags, flags, create_mode))
    return {.err = e};
  struct stat st{};
  if (::fstat(file.get(), &st)) return {.err = host_error()};
  if ((flags & kUnique) && multiple_names(st)) return {.err = kNotCapable};
  if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return {.err = d::EACCES_};
  if (defer_truncate && ::ftruncate(file.get(), 0)) return {.err = host_error()};
  claim_slot(slot, file.release(), Kind::File, flags, false, true, false);
  return {.v0 = uint64_t(slot)};
}

Result Vfs::open_tmp(const std::string& path, uint32_t flags, uint32_t permissions, int slot) {
  const uint32_t mode = flags & d::O_ACCMODE_;
  if (path.ends_with('/') || (flags & d::O_DIRECTORY_)) return {.err = d::ENOTDIR_};
  if ((flags & d::O_TRUNC_) && mode == d::O_RDONLY_) return {.err = d::EINVAL_};
  OwnedFd parent, file;
  std::string leaf;
  if (int e = tmp_parent(path, parent, leaf)) return {.err = e};
  // Only translate access/status bits when reopening a pinned inode. The
  // separate, restricted tmp creation path supplies O_CREAT/O_EXCL itself.
  const int host_flags = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_NONBLOCK_ | d::O_APPEND_)) |
      O_CLOEXEC | O_NOCTTY;

  // Existing files are reopened from a pinned, inspected O_PATH descriptor.
  // Creation is exclusive, never following a symlink, even if a concurrent
  // host operation replaces a name between the lookup and the open.
  OwnedFd node;
  const int e = pin(path, O_NOFOLLOW, true, node, flags & kUnique);
  if (e == d::ENOENT_ && (flags & d::O_CREAT_)) {
    if (int err = open_file(file, parent.get(), leaf.c_str(),
                            host_flags | O_CREAT | O_EXCL | O_NOFOLLOW, flags,
                            (permissions & 0777) & ~umask_)) return {.err = err};
  } else {
    if (e) return {.err = e};
    if ((flags & d::O_CREAT_) && (flags & d::O_EXCL_)) return {.err = d::EEXIST_};
    struct stat st{};
    if (::fstat(node.get(), &st)) return {.err = host_error()};
    if (S_ISDIR(st.st_mode)) return {.err = d::EISDIR_};
    if (!safe_tmp_inode(st)) return {.err = d::EACCES_};
    if (int err = open_file(file, AT_FDCWD, procfd(node.get()).c_str(), host_flags, flags))
      return {.err = err};
  }
  struct stat st{};
  if (::fstat(file.get(), &st)) return {.err = host_error()};
  if (!S_ISREG(st.st_mode) || !safe_tmp_inode(st)) return {.err = d::EACCES_};
  if ((flags & d::O_TRUNC_) && ::ftruncate(file.get(), 0)) return {.err = host_error()};
  claim_slot(slot, file.release(), Kind::File, flags, false, true, true);
  return {.v0 = uint64_t(slot)};
}

Result Vfs::mkdir(int at, const std::string& name, uint32_t mode) {
  std::string path, leaf;
  OwnedFd parent;
  if (int e = full_path(at, name, path)) return {.err = e};
  const bool tmp = tmp_suffix(path) != nullptr;
  if (int e = (tmp ? tmp_parent(path, parent, leaf)
                   : root_parent(path, parent, leaf)))
    return {.err = e};
  return host_result(::mkdirat(parent.get(), leaf.c_str(), (mode & 0777) & ~umask_));
}

Result Vfs::unlink(int at, const std::string& name, bool directory, bool no_symlinks) {
  std::string path, leaf;
  OwnedFd parent;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (!directory && path.ends_with('/')) return {.err = d::ENOTDIR_};
  const bool tmp = tmp_suffix(path) != nullptr;
  if (int e = (tmp ? tmp_parent(path, parent, leaf)
                   : root_parent(path, parent, leaf, no_symlinks)))
    return {.err = e};
  struct stat st{};
  if (int e = removal_target(parent.get(), leaf, tmp, st)) return {.err = e};
  if (no_symlinks && path.ends_with('/') && S_ISLNK(st.st_mode)) return {.err = d::ELOOP_};
  if (S_ISDIR(st.st_mode) != directory) return {.err = directory ? d::ENOTDIR_ : d::EISDIR_};
  return host_result(::unlinkat(parent.get(), leaf.c_str(), directory ? AT_REMOVEDIR : 0));
}

Result Vfs::rename(int from_at, const std::string& from, int to_at, const std::string& to) {
  return renameatx(from_at, from, to_at, to, 0);
}

Result Vfs::renameatx(int from_at, const std::string& from, int to_at,
                      const std::string& to, uint32_t flags) {
  constexpr uint32_t kSwap = 0x2;
  constexpr uint32_t kExcl = 0x4;
  constexpr uint32_t kNoFollowAny = 0x10;
  if (flags & ~(kSwap | kExcl | kNoFollowAny)) return {.err = d::EINVAL_};
  if ((flags & kSwap) && (flags & kExcl)) return {.err = d::EINVAL_};
  std::string src, dst, src_leaf, dst_leaf;
  OwnedFd src_parent, dst_parent;
  if (int e = full_path(from_at, from, src)) return {.err = e};
  if (int e = full_path(to_at, to, dst)) return {.err = e};
  const bool nf = (flags & kNoFollowAny) != 0;
  const bool src_tmp = tmp_suffix(src) != nullptr;
  const bool dst_tmp = tmp_suffix(dst) != nullptr;
  if (!src_tmp && !writable_root_) return {.err = d::EROFS_};
  if (!dst_tmp && !writable_root_) return {.err = d::EROFS_};
  if (int e = (src_tmp ? tmp_parent(src, src_parent, src_leaf)
                       : root_parent(src, src_parent, src_leaf, nf)))
    return {.err = e};
  if (int e = (dst_tmp ? tmp_parent(dst, dst_parent, dst_leaf)
                       : root_parent(dst, dst_parent, dst_leaf, nf)))
    return {.err = e};
  struct stat st{};
  if (int e = removal_target(src_parent.get(), src_leaf, src_tmp, st)) return {.err = e};
  if (nf && S_ISLNK(st.st_mode)) return {.err = d::ELOOP_};
  const bool dir = S_ISDIR(st.st_mode);
  if ((src.ends_with('/') || dst.ends_with('/')) && !dir) return {.err = d::ENOTDIR_};
  bool dst_exists = true;
  if (int e = removal_target(dst_parent.get(), dst_leaf, dst_tmp, st)) {
    if (e != d::ENOENT_) return {.err = e};
    dst_exists = false;
  } else {
    if (nf && S_ISLNK(st.st_mode)) return {.err = d::ELOOP_};
    if (flags & kExcl) return {.err = d::EEXIST_};
  }
  if ((flags & kSwap) && !dst_exists) return {.err = d::ENOENT_};
  int host_flags = 0;
  if (flags & kSwap) host_flags |= 2;  // Linux RENAME_EXCHANGE
  else if (flags & kExcl) host_flags |= 1;  // Linux RENAME_NOREPLACE
  return host_result(::syscall(SYS_renameat2, src_parent.get(), src_leaf.c_str(),
                               dst_parent.get(), dst_leaf.c_str(), host_flags));
}

Result Vfs::symlink(int at, const std::string& target, const std::string& name) {
  if (!writable_root_) return {.err = d::EROFS_};
  std::string path, leaf;
  OwnedFd parent;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (int e = root_parent(path, parent, leaf)) return {.err = e};
  return host_result(::symlinkat(target.c_str(), parent.get(), leaf.c_str()));
}

Result Vfs::link(int from_at, const std::string& from, int to_at, const std::string& to) {
  if (!writable_root_) return {.err = d::EROFS_};
  std::string src, dst, src_leaf, dst_leaf;
  OwnedFd src_parent, dst_parent;
  if (int e = full_path(from_at, from, src)) return {.err = e};
  if (int e = full_path(to_at, to, dst)) return {.err = e};
  if (int e = root_parent(src, src_parent, src_leaf)) return {.err = e};
  if (int e = root_parent(dst, dst_parent, dst_leaf)) return {.err = e};
  return host_result(::linkat(src_parent.get(), src_leaf.c_str(),
                              dst_parent.get(), dst_leaf.c_str(), 0));
}

Result Vfs::chmod(int at, const std::string& name, uint32_t mode, bool follow) {
  if (!writable_root_) return {.err = d::EROFS_};
  std::string path, leaf;
  OwnedFd parent;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (int e = root_parent(path, parent, leaf)) return {.err = e};
  return host_result(::fchmodat(parent.get(), leaf.c_str(),
                                static_cast<mode_t>(mode & 07777),
                                follow ? 0 : AT_SYMLINK_NOFOLLOW));
}

Result Vfs::fchmod(int fd, uint32_t mode) {
  if (!writable_root_) return {.err = d::EROFS_};
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  return host_result(::fchmod(s->fd.get(), static_cast<mode_t>(mode & 07777)));
}

Result Vfs::chflags(int at, const std::string& name, uint32_t flags, uint32_t uid,
                    uint64_t options) {
  std::string path, host_view;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (launchd_view(path, host_view) || device(kind(path))) return {.err = d::EROFS_};
  const bool tmp = tmp_suffix(path) != nullptr;
  OwnedFd node;
  if (options & 0x1000 /* FSOPT_RESOLVE_BENEATH */) return {.err = d::ENOTSUP_};
  if (options & 0x800 /* FSOPT_NOFOLLOW_ANY */) {
    if (int e = pin_nofollow_any(path, node)) return {.err = e};
  } else if (int e = pin(path, options & 1 ? O_NOFOLLOW : 0, false, node)) {
    return {.err = e};
  }
  if (!tmp && !writable_root_) return {.err = d::EROFS_};
  return {.err = change_flags(node.get(), flags, uid, tmp)};
}

Result Vfs::fchflags(int fd, uint32_t flags, uint32_t uid) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (s->kind != Kind::File || !s->writable_view) return {.err = d::EROFS_};
  // Fileport imports and shared-memory descriptors are not grants to write
  // guest metadata on arbitrary host inodes.
  std::string path, host_view;
  if (relative_path(s->fd.get(), path) || launchd_view(path, host_view)) return {.err = d::EROFS_};
  if (!s->tmp_backed && !writable_root_) return {.err = d::EROFS_};
  if (s->tmp_backed && (!tmp_suffix(path) || !tmp_still_isolated())) return {.err = d::EACCES_};
  return {.err = change_flags(s->fd.get(), flags, uid, s->tmp_backed)};
}

Result Vfs::chown(int at, const std::string& name, bool follow) {
  if (!writable_root_) return {.err = d::EROFS_};
  struct stat st{};
  const int e = stat(at, name, follow, st);
  return e ? Result{.err = e} : Result{};
}

Result Vfs::fchown(int fd) {
  if (!writable_root_) return {.err = d::EROFS_};
  return lookup(fd) ? Result{} : Result{.err = d::EBADF_};
}

Result Vfs::utimes(int at, const std::string& name, bool follow) {
  if (!writable_root_) return {.err = d::EROFS_};
  struct stat st{};
  const int e = stat(at, name, follow, st);
  return e ? Result{.err = e} : Result{};
}

Result Vfs::futimes(int fd) {
  if (!writable_root_) return {.err = d::EROFS_};
  return lookup(fd) ? Result{} : Result{.err = d::EBADF_};
}

Result Vfs::ftruncate(int fd, uint64_t size) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (!s->writable_view) return {.err = d::EROFS_};
  if (s->tmp_backed && !tmp_still_isolated()) return {.err = d::EACCES_};
  if ((s->flags & d::O_ACCMODE_) == d::O_RDONLY_) return {.err = d::EBADF_};
  if (size > INT64_MAX) return {.err = d::EINVAL_};
  struct stat st{};
  if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
  if (!S_ISREG(st.st_mode)) return {.err = d::EACCES_};
  if (s->tmp_backed && !safe_tmp_inode(st)) return {.err = d::EACCES_};
  return host_result(::ftruncate(s->fd.get(), static_cast<off_t>(size)));
}

Result Vfs::truncate(const std::string& path, uint64_t size) {
  if (size > INT64_MAX) return {.err = d::EINVAL_};
  auto r = open(d::AT_FDCWD_, path, d::O_WRONLY_);
  if (r.err) return r;
  const int fd = static_cast<int>(r.v0);
  auto result = ftruncate(fd, size);
  close(fd);
  return result;
}

Result Vfs::fsync(int fd) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (!s->writable_view) return {.err = d::EROFS_};
  if (s->tmp_backed && !tmp_still_isolated()) return {.err = d::EACCES_};
  struct stat st{};
  if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
  if (s->tmp_backed && !safe_tmp_inode(st)) return {.err = d::EACCES_};
  return host_result(::fsync(s->fd.get()));
}

Result Vfs::fdatasync(int fd) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (!s->writable_view) return {.err = d::EROFS_};
  if (s->tmp_backed && !tmp_still_isolated()) return {.err = d::EACCES_};
  struct stat st{};
  if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
  if (s->tmp_backed && !safe_tmp_inode(st)) return {.err = d::EACCES_};
  return host_result(::fdatasync(s->fd.get()));
}

namespace {
void fill_darwin_statfs(const GuestMount& m, const struct statfs& hs, uint8_t* out) {
  std::memset(out, 0, 2168);
  const uint32_t bsize = 4096;
  const int32_t iosize = 1 << 20;
  const uint64_t blocks = static_cast<uint64_t>(hs.f_blocks) * hs.f_bsize / bsize;
  const uint64_t bfree = static_cast<uint64_t>(hs.f_bfree) * hs.f_bsize / bsize;
  const uint64_t bavail = static_cast<uint64_t>(hs.f_bavail) * hs.f_bsize / bsize;
  std::memcpy(out + 0, &bsize, 4);
  std::memcpy(out + 4, &iosize, 4);
  std::memcpy(out + 8, &blocks, 8);
  std::memcpy(out + 16, &bfree, 8);
  std::memcpy(out + 24, &bavail, 8);
  const uint64_t files = hs.f_files;
  const uint64_t ffree = hs.f_ffree;
  std::memcpy(out + 32, &files, 8);
  std::memcpy(out + 40, &ffree, 8);
  const int32_t fsid[2] = {
      m.fsid, std::strcmp(m.type, "apfs") == 0 ? 0x1a : 0x13};
  std::memcpy(out + 48, fsid, 8);
  uint32_t type = static_cast<uint32_t>(fsid[1]);
  uint32_t flags = m.flags;
  std::memcpy(out + 60, &type, 4);
  std::memcpy(out + 64, &flags, 4);
  std::strncpy(reinterpret_cast<char*>(out + 72), m.type, 15);
  std::strncpy(reinterpret_cast<char*>(out + 88), m.on, 1023);
  std::strncpy(reinterpret_cast<char*>(out + 1112), m.from, 1023);
}
}  // namespace

Result Vfs::statfs(int at, const std::string& name, uint8_t* out, size_t size) const {
  if (!out || size < 2168) return {.err = d::EINVAL_};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  OwnedFd pinned;
  if (int e = pin(path, 0, false, pinned)) return {.err = e};
  struct statfs hs{};
  if (::fstatfs(pinned.get(), &hs) < 0) return {.err = host_error()};
  fill_darwin_statfs(mount_of(path), hs, out);
  return {};
}

Result Vfs::fstatfs(int fd, uint8_t* out, size_t size) const {
  if (!out || size < 2168) return {.err = d::EINVAL_};
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  struct statfs hs{};
  if (::fstatfs(s->fd.get(), &hs) < 0) return {.err = host_error()};
  std::string guest_path;
  if (getpath(fd, guest_path) != 0 || guest_path.empty()) guest_path = "/";
  fill_darwin_statfs(mount_of(guest_path), hs, out);
  return {};
}

Result Vfs::getfsstat(uint8_t* out, size_t size) const {
  const size_t max = out ? size / 2168 : 0;
  size_t n = 0;
  for (const GuestMount& m : kGuestMounts) {
    if (!out || n >= max) { ++n; continue; }
    struct statfs hs{};
    OwnedFd pinned;
    if (pin(m.on, 0, false, pinned) == 0)
      (void)::fstatfs(pinned.get(), &hs);
    fill_darwin_statfs(m, hs, out + n * 2168);
    ++n;
  }
  return {.v0 = out ? std::min(n, max) : n};
}

Result Vfs::pathconf(int at, const std::string& name, int name_id) const {
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  OwnedFd node;
  if (int e = pin(path, 0, false, node); e) return {.err = e};
  // Darwin _PC_* values. Report the virtual APFS-style root limits used by
  // statfs/getattrlist rather than leaking host filesystem constants.
  switch (name_id) {
    case 1: return {.v0 = 127};      // _PC_LINK_MAX
    case 2: return {.v0 = 255};      // _PC_MAX_CANON
    case 3: return {.v0 = 255};      // _PC_MAX_INPUT
    case 4: return {.v0 = 255};      // _PC_NAME_MAX
    case 5: return {.v0 = 1024};     // _PC_PATH_MAX
    case 6: return {.v0 = 512};      // _PC_PIPE_BUF
    case 7: return {.v0 = 1};        // _PC_CHOWN_RESTRICTED
    case 8: return {.v0 = 1};        // _PC_NO_TRUNC
    case 9: return {.v0 = 0};        // _PC_VDISABLE
    case 10: return {.v0 = 255};     // _PC_NAME_CHARS_MAX
    case 11: return {.v0 = 1};       // _PC_CASE_SENSITIVE
    case 12: return {.v0 = 1};       // _PC_CASE_PRESERVING
    case 13: return {.v0 = 0};       // _PC_EXTENDED_SECURITY_NP
    case 14: return {.v0 = 0};       // _PC_AUTH_OPAQUE_NP
    case 15: return {.v0 = 0};       // _PC_2_SYMLINKS
    case 16: return {.v0 = 4096};    // _PC_ALLOC_SIZE_MIN
    case 17: return {.v0 = 0};       // _PC_ASYNC_IO
    case 18: return {.v0 = 64};      // _PC_FILESIZEBITS
    default: return {.err = d::EINVAL_};
  }
}

int Vfs::socket_host_path(const std::string& name, std::string& out) const {
  if (root_ < 0) return d::ENOENT_;
  if (!writable_root_) return d::EROFS_;
  if (name.empty() || name.front() != '/') return d::EINVAL_;
  if (name.size() >= 1024) return d::ENAMETOOLONG_;
  std::string rel = name.substr(1);
  if (rel.empty()) return d::EINVAL_;
  // Resolve each parent component inside root_ with RESOLVE_IN_ROOT. This
  // follows guest-internal symlinks (e.g. /var -> private/var) without ever
  // letting an absolute symlink escape the virtual root.
  OwnedFd dir;
  dir.reset(::fcntl(root_, F_DUPFD_CLOEXEC, 3));
  if (dir.get() < 0) return host_error();
  size_t pos = 0;
  std::string leaf;
  while (pos < rel.size()) {
    size_t slash = rel.find('/', pos);
    std::string comp = rel.substr(pos, slash == std::string::npos ? std::string::npos : slash - pos);
    if (comp.empty()) {
      if (slash == std::string::npos) break;
      pos = slash + 1;
      continue;
    }
    if (comp == "." || comp == "..") return d::EINVAL_;
    if (slash == std::string::npos) {
      leaf = comp;
      break;
    }
    open_how how{};
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
    int next = static_cast<int>(::syscall(SYS_openat2, dir.get(), comp.c_str(), &how, sizeof(how)));
    if (next < 0 && errno == ENOENT) {
      if (::mkdirat(dir.get(), comp.c_str(), 0755) != 0 && errno != EEXIST)
        return host_error();
      next = static_cast<int>(::syscall(SYS_openat2, dir.get(), comp.c_str(), &how, sizeof(how)));
    }
    if (next < 0) return host_error();
    dir.reset(next);
    pos = slash + 1;
  }
  if (leaf.empty() || leaf == "." || leaf == "..") return d::EINVAL_;
  char proc[64];
  std::snprintf(proc, sizeof proc, "/proc/self/fd/%d", dir.get());
  char host_parent[PATH_MAX + 1];
  const ssize_t n = ::readlink(proc, host_parent, PATH_MAX);
  if (n < 0 || n > PATH_MAX) return host_error();
  host_parent[n] = '\0';
  out.assign(host_parent, static_cast<size_t>(n));
  if (!out.empty() && out.back() != '/') out.push_back('/');
  out += leaf;
  if (out.size() < sizeof(sockaddr_un::sun_path)) return 0;
  // A long session prefix must not move the socket away from the inode
  // launchd inspects by pathname. Shorten just that prefix using the pinned
  // root and the already resolved parent, never the raw guest path.
  std::string relative;
  constexpr size_t prefix = sizeof("/proc/self/fd/") - 1;
  // Reserve ten decimal digits so bind and connect make the same choice
  // even when the two processes have different root descriptor numbers.
  if (!guest_path_from_host(out, relative) &&
      prefix + 10 + relative.size() < sizeof(sockaddr_un::sun_path)) {
    out = "/proc/self/fd/" + std::to_string(root_) + relative;
    return 0;
  }
  return long_socket_host_path(name, out);
}

int Vfs::long_socket_host_path(const std::string& name, std::string& out) const {
  if (root_ < 0) return d::ENOENT_;
  if (long_socket_dir_.get() < 0) {
    open_how how{};
    how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS;
    int fd = static_cast<int>(
        ::syscall(SYS_openat2, root_, ".cider-unix", &how, sizeof(how)));
    if (fd < 0 && errno == ENOENT) {
      if (::mkdirat(root_, ".cider-unix", 0700) != 0 && errno != EEXIST)
        return host_error();
      fd = static_cast<int>(
          ::syscall(SYS_openat2, root_, ".cider-unix", &how, sizeof(how)));
    }
    if (fd < 0) return host_error();
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
      const int e = host_error();
      ::close(fd);
      return e;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid()) {
      ::close(fd);
      return d::EACCES_;
    }
    long_socket_dir_.reset(fd);
  }
  uint64_t h = 1469598103934665603ull;
  for (unsigned char c : name) {
    h ^= c;
    h *= 1099511628211ull;
  }
  char hex[24];
  std::snprintf(hex, sizeof hex, "%016llx",
                static_cast<unsigned long long>(h));
  out = "/proc/self/fd/" + std::to_string(long_socket_dir_.get()) + "/" + hex;
  return 0;
}

bool Vfs::has_fd(int fd) const { return lookup(fd) != nullptr; }

bool Vfs::is_socket(int fd) const {
  const auto* s = lookup(fd);
  return s && s->socket;
}

bool Vfs::socket_address(int fd, std::vector<uint8_t>& out) const {
  const auto* s = lookup(fd);
  if (!s || !s->socket || s->socket_addr.empty()) return false;
  out = s->socket_addr;
  return true;
}

void Vfs::set_socket_address(int fd, const std::vector<uint8_t>& raw,
                             const std::string& host) {
  auto* s = lookup(fd);
  if (!s || !s->socket || s->file_id == 0) return;
  for (int i = 0; i < 512; ++i) {
    auto& slot = slots_[i];
    if (slot.occupied() && slot.socket && slot.file_id == s->file_id) {
      slot.socket_addr = raw;
      slot.socket_bound_host = host;
    }
  }
}

bool Vfs::bound_socket_for_host(const std::string& host,
                                std::vector<uint8_t>& out) const {
  if (host.empty()) return false;
  for (int i = 0; i < 512; ++i) {
    const auto* s = lookup(i);
    if (s && s->socket && !s->socket_bound_host.empty() &&
        s->socket_bound_host == host && !s->socket_addr.empty()) {
      out = s->socket_addr;
      return true;
    }
  }
  return false;
}

int Vfs::guest_path_from_host(const std::string& host, std::string& guest) const {
  if (root_ < 0) return d::ENOENT_;
  std::string root;
  if (int e = fdname(root_, root)) return e;
  if (root.empty() || root.front() != '/' || root.ends_with(" (deleted)") ||
      host.ends_with(" (deleted)"))
    return d::ENOENT_;
  while (root.size() > 1 && root.back() == '/') root.pop_back();
  if (host.size() <= root.size() || host.compare(0, root.size(), root) != 0 ||
      host[root.size()] != '/')
    return d::ENOENT_;
  guest = host.substr(root.size());
  if (guest.empty() || guest.front() != '/' || guest.size() >= 104)
    return d::ENAMETOOLONG_;
  return 0;
}

Result Vfs::install_kqueue(int host_fd, Guard guard) {
  if (host_fd < 0) return {.err = d::EBADF_};
  const int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  claim_slot(slot, host_fd, Kind::Kqueue, d::O_RDWR_ | d::O_CLOEXEC_ | d::O_CLOFORK_,
             false, false, false);
  slots_[slot].guard = guard;
  return {.v0 = static_cast<uint64_t>(slot)};
}

void Vfs::forget_reset_kqueues() {
  // kevent::reset_after_{fork,exec} already closed every queue and alias.
  // A new host resource may already own the same number.
  for (int i = 0; i < 512; ++i) {
    auto& s = slots_[i];
    if (s.kind != Kind::Kqueue) continue;
    s.fd.release();
    s.clear();
  }
}

Result Vfs::install_file(int host_fd, uint32_t flags) {
  if (host_fd < 0) return {.err = d::EBADF_};
  const int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  claim_slot(slot, host_fd, Kind::File, flags, false, true, false);
  return {.v0 = static_cast<uint64_t>(slot)};
}

Result Vfs::install_semaphore(int host_fd) {
  if (host_fd < 0) return {.err = d::EBADF_};
  struct stat st{};
  if (::fstat(host_fd, &st)) return {.err = host_error()};
  if (!S_ISREG(st.st_mode) || st.st_size < static_cast<off_t>(sizeof(uint32_t)))
    return {.err = d::EINVAL_};
  const int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  claim_slot(slot, host_fd, Kind::Semaphore, d::O_CLOEXEC_, false, false, false);
  return {.v0 = static_cast<uint64_t>(slot)};
}

int Vfs::semaphore_fd(int fd) const {
  const auto* s = slots_.lookup(fd);
  return s && s->kind == Kind::Semaphore ? s->fd.get() : -1;
}

Result Vfs::install_socket(int host_fd, uint32_t flags) {
  if (host_fd < 0) return {.err = d::EBADF_};
  const int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  claim_slot(slot, host_fd, Kind::File, flags, true, true, false);
  return {.v0 = static_cast<uint64_t>(slot)};
}

Result Vfs::pipe(uint32_t flags) {
  constexpr uint32_t supported = d::O_NONBLOCK_ | d::O_CLOEXEC_ | d::O_CLOFORK_;
  if (flags & ~supported) return {.err = d::EINVAL_};
  const int read_slot = free_slot(0);
  if (read_slot < 0) return {.err = d::EMFILE_};
  const int write_slot = free_slot(read_slot + 1);
  if (write_slot < 0) return {.err = d::EMFILE_};
  int host_flags = O_CLOEXEC;
  if (flags & d::O_NONBLOCK_) host_flags |= O_NONBLOCK;
  int fds[2] = {-1, -1};
  if (::pipe2(fds, host_flags) != 0) return {.err = host_error()};
  claim_slot(read_slot, fds[0], Kind::Pipe, d::O_RDONLY_ | flags, false, false, false);
  claim_slot(write_slot, fds[1], Kind::Pipe, d::O_WRONLY_ | flags, false, false, false);
  return {.v0 = static_cast<uint64_t>(read_slot),
          .v1 = static_cast<uint64_t>(write_slot)};
}

bool Vfs::is_kqueue(int fd) const {
  const auto* s = lookup(fd);
  return s && s->kind == Kind::Kqueue;
}

bool Vfs::is_pipe(int fd) const {
  const auto* s = lookup(fd);
  return s && s->kind == Kind::Pipe;
}

bool Vfs::is_fsevents_device(int fd) const {
  const auto* s = lookup(fd);
  return s && s->kind == Kind::Fsevents;
}

bool Vfs::is_fsevents_watcher(int fd) const {
  const auto* s = lookup(fd);
  return s && s->kind == Kind::FseventsWatcher;
}

Result Vfs::fsevents_clone(int device_fd) {
  const auto* device = lookup(device_fd);
  if (!device) return {.err = d::EBADF_};
  if (device->kind != Kind::Fsevents) return {.err = d::ENOTTY_};
  int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  int pfd[2] = {-1, -1};
  // The translated CPU must never sleep inside a watcher read. Keep
  // guest O_NONBLOCK independent and park blocking callers in the runtime.
  if (::pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) return {.err = host_error()};
  claim_slot(slot, pfd[0], Kind::FseventsWatcher, d::O_RDONLY_, false, false, false);
  slots_[slot].watcher_writer = std::make_shared<OwnedFd>(pfd[1]);
  return {.v0 = static_cast<uint64_t>(slot)};
}

int Vfs::host_fd_of_guest(int fd) const {
  const auto* s = lookup(fd);
  return s ? s->fd.get() : -1;
}

int Vfs::guest_fd_of_host(int host_fd) const {
  if (host_fd < 0) return -1;
  for (int i = 0; i < 512; ++i) {
    const auto* s = lookup(i);
    if (s && s->fd.get() == host_fd) return i;
  }
  return -1;
}

Result Vfs::umask(uint32_t mask) {
  uint32_t old = umask_;
  umask_ = mask & 0777;
  return {.v0 = old};
}

const Vfs::Slot* Vfs::lookup(int fd) const {
  const auto* s = slots_.lookup(fd);
  return s && s->kind != Kind::Semaphore ? s : nullptr;
}
int Vfs::free_slot(int start) const { return slots_.free_from(start); }

int Vfs::relative_path(int fd, std::string& path) const {
  if (root_ == AT_FDCWD || root_ < 0) return d::ENOENT_;
  std::string root, host;
  if (int e = fdname(root_, root)) return e;
  if (int e = fdname(fd, host)) return e;
  if (root.empty() || root[0] != '/' || host.empty() || host[0] != '/' ||
      host.ends_with(" (deleted)") || root.ends_with(" (deleted)")) return d::ENOENT_;
  if (tmp_.get() >= 0) {
    std::string scratch;
    if (int e = fdname(tmp_.get(), scratch)) return e;
    if (scratch.empty() || scratch[0] != '/' || scratch.ends_with(" (deleted)"))
      return d::EACCES_;
    if (contains_path(root, scratch) || contains_path(scratch, root))
      return d::EACCES_;
    if (contains_path(scratch, host)) {
      path = "/tmp" + host.substr(scratch.size());
      return path.size() < 1024 ? 0 : d::ENAMETOOLONG_;
    }
  }
  if (!launchd_view_root_.empty() && contains_path(launchd_view_root_, host))
    path = host.substr(launchd_view_root_.size());
  else if (root == host) path = "/";
  else if (root == "/") path = host;
  else if (host.size() > root.size() && host.starts_with(root) && host[root.size()] == '/')
    path = host.substr(root.size());
  else return d::EACCES_;
  return path.size() < 1024 ? 0 : d::ENAMETOOLONG_;
}
int Vfs::getcwd(std::string& path) const {
  if (cwd_.get() >= 0) return relative_path(cwd_.get(), path);
  path = "/";
  return 0;
}
int Vfs::getpath(int fd, std::string& path) const {
  auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  if (const char* dev = device(s->kind)) { path = dev; return 0; }
  if (s->kind != Kind::File) return d::ENOENT_;  // never reveal host stdio paths
  return relative_path(s->fd.get(), path);
}
int Vfs::inode_path(uint32_t dev, uint64_t ino, std::string& path) const {
  if (!ino) return d::ENOENT_;
  // stat64 and ATTR_CMN_DEVID publish virtual mount IDs, never st_dev
  // from the host overlay. Resolve each candidate before comparing its ID.
  auto matches = [&](int host_fd) {
    struct stat st{};
    return host_fd >= 0 && ::fstat(host_fd, &st) == 0 &&
           static_cast<uint64_t>(st.st_ino) == ino;
  };
  if (dev == bsd_abi::kRootFsid && matches(root_)) {
    path = "/";
    return 0;
  }
  std::string candidate;
  auto select = [&] {
    if (static_cast<uint32_t>(identity_mount_of(candidate).fsid) != dev) return false;
    path = candidate;
    return true;
  };
  if (matches(cwd_.get()) && !getcwd(candidate) && select()) return 0;
  if (listed_paths_) {
    for (auto* index : {&listed_paths_->recent, &listed_paths_->previous}) {
      auto it = index->find({dev, ino});
      if (it == index->end()) continue;
      // Reopen through the same guest root. Never follow a replacement
      // symlink, or report a stale name after a rename or mount change.
      OwnedFd node;
      if (!pin(it->second, O_NOFOLLOW, true, node) && matches(node.get()) &&
          !relative_path(node.get(), candidate) && select()) return 0;
      index->erase(it);
    }
  }
  for (int fd = 0; fd < 512; ++fd) {
    const auto* s = lookup(fd);
    if (s && s->kind == Kind::File && matches(s->fd.get()) &&
        !getpath(fd, candidate) && select()) return 0;
  }
  return d::ENOENT_;
}
int Vfs::full_path(int at, const std::string& name, std::string& path) const {
  if (name.empty()) return d::ENOENT_;
  if (name.front() == '/') { path = name; return 0; }
  if (at == d::AT_FDCWD_) {
    if (int e = getcwd(path)) return e;
  } else {
    auto* s = lookup(at);
    if (!s) return d::EBADF_;
    struct stat st{};
    if (::fstat(s->fd.get(), &st)) return host_error();
    if (s->kind != Kind::File || !S_ISDIR(st.st_mode)) return d::ENOTDIR_;
    if (int e = relative_path(s->fd.get(), path)) return e;
  }
  if (path != "/") path += '/';
  path += name;  // leave symlinks, trailing slashes and '..' to openat2
  return path.size() < 1024 ? 0 : d::ENAMETOOLONG_;
}
Vfs::Kind Vfs::kind(const std::string& p) {
  if (p == "/dev/null" || p == "/dev/console") return Kind::Null;
  if (p == "/dev/random") return Kind::Random;
  if (p == "/dev/urandom") return Kind::Urandom;
  if (p == "/dev/fsevents") return Kind::Fsevents;
  return Kind::File;
}
const char* Vfs::device(Kind k) {
  switch (k) {
    case Kind::Null: return "/dev/null";
    case Kind::Random: return "/dev/random";
    case Kind::Urandom: return "/dev/urandom";
    // The outer /dev/fsevents descriptor only carries ioctls; the watcher
    // descriptor returned by FSEVENTS_CLONE carries the readable event pipe.
    case Kind::Fsevents: return "/dev/null";
    default: return nullptr;
  }
}
// Named Seatbelt profiles can have different capitalization in the firmware
// and the requesting service. On a case-sensitive extraction, resolve only a
// unique ASCII match in the original profile directory. Never invent a policy.
static int pin_profile(int root, std::string_view path, int flags, OwnedFd& out) {
  constexpr std::string_view dir = "/System/Library/Sandbox/Profiles/";
  if (!path.starts_with(dir)) return d::ENOENT_;
  const auto leaf = path.substr(dir.size());
  if (!leaf.ends_with(".sb") || leaf.find('/') != leaf.npos) return d::ENOENT_;
  OwnedFd parent;
  if (scoped_open(parent, root, dir.data(), O_RDONLY | O_DIRECTORY, d::O_NOFOLLOW_ANY_))
    return d::ENOENT_;
  const auto close_dir = [](DIR* dir) { ::closedir(dir); };
  std::unique_ptr<DIR, decltype(close_dir)> entries(::fdopendir(parent.get()));
  if (!entries) return d::ENOENT_;
  const int fd = parent.release();  // owned by entries until closedir
  const auto fold = [](char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
  std::string match;
  for (;;) {
    errno = 0;
    const dirent* entry = ::readdir(entries.get());
    if (!entry) {
      if (errno || match.empty()) return d::ENOENT_;
      break;
    }
    const std::string_view name(entry->d_name);
    if (!std::equal(name.begin(), name.end(), leaf.begin(), leaf.end(),
                    [&](char a, char b) { return fold(a) == fold(b); })) continue;
    if (name == leaf || !match.empty()) return d::ENOENT_;
    match = name;
  }
  OwnedFd file;
  if (int e = scoped_open(file, fd, match.c_str(), O_PATH | O_NOFOLLOW | flags,
                          kResolveBeneath | d::O_NOFOLLOW_ANY_)) return e;
  struct stat st{};
  if (::fstat(file.get(), &st)) return host_error();
  if (!S_ISREG(st.st_mode)) return d::ENOENT_;
  out.reset(file.release());
  return 0;
}

int Vfs::pin(const std::string& path, int flags, bool no_symlinks, OwnedFd& out,
             bool unique) const {
  if (const char* rel = tmp_suffix(path)) {
    if (!no_parent_component(rel) || !tmp_still_isolated()) return d::EACCES_;
    open_how how{};
    how.flags = O_PATH | O_CLOEXEC | flags;
    how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS;
    out.reset(static_cast<int>(::syscall(SYS_openat2, tmp_.get(), rel, &how, sizeof(how))));
    if (out.get() < 0) return host_error();
    struct stat st{};
    if (::fstat(out.get(), &st)) return host_error();
    if (unique && multiple_names(st)) return kNotCapable;
    if (!safe_tmp_inode(st)) return d::EACCES_;
  } else if (const char* dev = device(kind(path))) {
    out.reset(::open(dev, flags | O_CLOEXEC | O_PATH | O_NOFOLLOW));
  } else {
    const int error = scoped_open(out, root_, path.c_str(), O_PATH | flags,
                                  no_symlinks ? d::O_NOFOLLOW_ANY_ : 0);
    return error == d::ENOENT_ ? pin_profile(root_, path, flags, out) : error;
  }
  return out.get() < 0 ? host_error() : 0;  // no less-restrictive fallback
}

// Resolve an absolute guest path while forbidding symlinks in every
// intermediate component, but still addressing a final symlink itself. This
// matches XNU's NOFOLLOW_ANY semantics for lstat/getattrlist/xattr lookups.
int Vfs::pin_nofollow_any(const std::string& path, OwnedFd& out) const {
  if (device(kind(path))) return pin(path, O_NOFOLLOW, false, out);
  if (path.size() <= 1 || path.back() == '/') return pin(path, O_NOFOLLOW, true, out);
  const size_t slash = path.rfind('/');
  if (slash == std::string::npos || slash + 1 >= path.size())
    return pin(path, O_NOFOLLOW, true, out);
  const std::string dir = slash == 0 ? "/" : path.substr(0, slash);
  const std::string leaf = path.substr(slash + 1);
  if (leaf == "." || leaf == "..") return pin(path, O_NOFOLLOW, true, out);
  OwnedFd parent;
  if (int e = pin(dir, O_DIRECTORY, true, parent)) return e;
  out.reset(::openat(parent.get(), leaf.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
  if (out.get() < 0) return host_error();
  if (tmp_suffix(path)) {
    struct stat st{};
    if (::fstat(out.get(), &st)) return host_error();
    if (!safe_tmp_inode(st)) return d::EACCES_;
  }
  return 0;
}

int Vfs::xattr_pin(const std::string& path, uint64_t options, OwnedFd& out) const {
  if (options & kXattrResolveBeneath) return d::ENOTSUP_;
  const bool no_links = (options & kXattrNoFollowAny) != 0;
  const bool follow = !(options & (kXattrNoFollow | kXattrNoFollowAny));
  if (no_links && !follow) return pin_nofollow_any(path, out);
  return pin(path, follow ? 0 : O_NOFOLLOW, no_links, out);
}

Result Vfs::open(int at, const std::string& name, uint32_t flags, uint32_t permissions) {
  const bool beneath = flags & kResolveBeneath;
  if (beneath && name.starts_with('/')) return {.err = kNotCapable};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  const auto k = kind(path);
  const auto mode = flags & d::O_ACCMODE_;
  const bool search = flags & d::O_SEARCH_;
  if (mode == 3 || (search && (mode || (flags & (d::O_CREAT_ | d::O_TRUNC_ |
                                                  d::O_SYMLINK_ | d::O_EVTONLY_ | kOpenLocks)))))
    return {.err = d::EINVAL_};
  const bool in_tmp = tmp_suffix(path) != nullptr;
  if (!in_tmp && !writable_root_ &&
      ((flags & (d::O_CREAT_ | d::O_TRUNC_)) ||
       (mode && k != Kind::Null && k != Kind::Fsevents)))
    return {.err = d::EROFS_};
  constexpr uint32_t supported = d::O_ACCMODE_ | d::O_NOFOLLOW_ | d::O_DIRECTORY_ |
      d::O_CLOEXEC_ | d::O_CLOFORK_ | d::O_NONBLOCK_ | d::O_NOCTTY_ | d::O_NOFOLLOW_ANY_ |
      d::O_SYMLINK_ | d::O_APPEND_ | d::O_EXCL_ | d::O_CREAT_ | d::O_TRUNC_ |
      d::O_EVTONLY_ | d::O_SEARCH_ | kOpenLocks | kUnique | kResolveBeneath;
  if (flags & ~supported) return {.err = d::ENOTSUP_};
  // XNU O_EVTONLY is a read-only descriptor used only for fstat/kevent/close;
  // the real file permissions are still enforced by the host open below.
  flags &= ~d::O_EVTONLY_;
  int slot = free_slot(0);
  if (slot < 0) return {.err = d::EMFILE_};
  std::string host_view;
  const int view = launchd_view(path, host_view);
  if (view < 0) return {.err = d::ENOENT_};
  // Private tmp and profile views forbid symlink traversal and '..'. For
  // ordinary vnodes let openat2 resolve even in-tree '..' against the dirfd.
  if (beneath && (in_tmp || view || k != Kind::File) && !no_parent_component(name))
    return {.err = kNotCapable};
  const int base = !beneath ? root_ : at != d::AT_FDCWD_ ? lookup(at)->fd.get()
                                  : cwd_.get() >= 0 ? cwd_.get() : root_;
  const bool writing = mode || (flags & (d::O_CREAT_ | d::O_TRUNC_));
  if (view && writing) return {.err = d::EROFS_};
  if (in_tmp && writing) return open_tmp(path, flags, permissions, slot);
  if (!in_tmp && writable_root_ && k == Kind::File && writing)
    return open_root_writable(base, beneath ? name : path, flags, permissions, slot);
  int path_flags = !search && (flags & d::O_DIRECTORY_) ? O_DIRECTORY : 0;
  if (flags & (d::O_NOFOLLOW_ | d::O_SYMLINK_)) path_flags |= O_NOFOLLOW;
  OwnedFd node;
  if (view > 0) {
    if (!no_parent_component(path)) return {.err = d::EACCES_};
    open_how how{};
    how.flags = O_PATH | O_CLOEXEC | path_flags;
    how.resolve = RESOLVE_NO_SYMLINKS;
    node.reset(static_cast<int>(::syscall(SYS_openat2, AT_FDCWD, host_view.c_str(), &how, sizeof how)));
    if (node.get() < 0) return {.err = host_error()};
  } else if (beneath && !in_tmp && k == Kind::File) {
    if (int e = scoped_open(node, base, name.c_str(), O_PATH | path_flags,
                            flags & (kResolveBeneath | d::O_NOFOLLOW_ANY_))) return {.err = e};
  } else if (int e = pin(path, path_flags, flags & d::O_NOFOLLOW_ANY_, node, flags & kUnique)) {
    return {.err = e};
  }
  struct stat st{};
  if (::fstat(node.get(), &st)) return {.err = host_error()};
  if ((flags & kUnique) && multiple_names(st)) return {.err = kNotCapable};
  if (S_ISLNK(st.st_mode) && !(flags & d::O_SYMLINK_)) return {.err = d::ELOOP_};
  const bool writable = !view && k == Kind::File && (in_tmp || writable_root_);
  if (search) {
    // O_PATH pins the directory without requiring read permission. It does
    // not check search permission on the last component, so do that here.
    if (!S_ISDIR(st.st_mode)) return {.err = d::ENOTDIR_};
    if (int e = pinned_access(node.get(), X_OK, true)) return {.err = e};
    claim_slot(slot, node.release(), k, flags, false, writable, in_tmp);
    return {.v0 = uint64_t(slot)};
  }
  if (k == Kind::File && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
    return {.err = d::EACCES_};
  if (k != Kind::File && !S_ISCHR(st.st_mode)) return {.err = d::EACCES_};
  if (!S_ISLNK(st.st_mode)) {
    // Reopen *the inspected inode*, not the pathname (which may have changed).
    // No caller-controlled string enters this host procfs lookup.
    const int host_flags = d::open_flags_to_linux(flags & (d::O_ACCMODE_ | d::O_NONBLOCK_)) |
        O_CLOEXEC | O_NOCTTY;
    if (int e = open_file(node, AT_FDCWD, procfd(node.get()).c_str(), host_flags, flags))
      return {.err = e};
  } else if (flags & kOpenLocks) {
    return {.err = d::ENOTSUP_};  // O_PATH symlinks cannot carry flock.
  }
  claim_slot(slot, node.release(), k, flags, false, writable, in_tmp);
  return {.v0 = uint64_t(slot)};
}
Result Vfs::open_guarded(const std::string& name, uint32_t flags, uint32_t permissions,
                         Guard guard) {
  auto result = open(d::AT_FDCWD_, name, flags | d::O_CLOFORK_, permissions);
  if (!result.err) slots_[result.v0].guard = guard;
  return result;
}

Result Vfs::change_guard(int fd, const uint64_t* old_id, uint32_t old_attrs,
                         const uint64_t* new_id, uint32_t new_attrs, int fdflags) {
  if (!lookup(fd)) return {.err = d::EBADF_};
  auto& s = slots_[fd];
  const bool guarded = s.guard.attrs != 0;
  if (guarded) {
    if (!old_id || !old_attrs) return {.err = d::EINVAL_};
    if (!*old_id) return {.err = d::EPERM_};
  } else if (old_id || old_attrs) {
    return {.err = d::EINVAL_};
  }
  if (new_id) {
    if (!*new_id || !Guard::valid_attrs(new_attrs)) return {.err = d::EINVAL_};
  } else if (!guarded || new_attrs) {
    return {.err = d::EINVAL_};
  }
  if (guarded && (*old_id != s.guard.id || old_attrs != s.guard.attrs))
    return {.err = d::EPERM_};

  if (!new_id) {
    s.guard = {};
    s.setfd(fdflags);
  } else {
    // Replacing GUARD_CLOSE releases its forced CLOFORK unless the
    // caller requests that bit back. An independent CLOFORK survives.
    if (guarded && (s.guard.attrs & Guard::Close)) s.clofork = false;
    if ((new_attrs & Guard::Close) || (guarded && (fdflags & 2))) s.clofork = true;
    s.cloexec = true;
    s.guard = {*new_id, new_attrs};
  }
  return {};
}

int Vfs::fileport_fd(int fd, int& host_fd) const {
  const auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  if (int e = s->guard.check(Guard::Fileport)) return e;
  if (s->kind == Kind::Kqueue) return d::EINVAL_;
  host_fd = s->fd.get();
  return 0;
}

Result Vfs::close(int fd, const uint64_t* guard_id) {
  auto* s = slots_.lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (int e = s->guard.check(Guard::Close, guard_id)) return {.err = e};
  if (closing_) {
    if (int e = closing_(s->fd.get())) return {.err = e};
  }
  s->clear();
  return {};
}
void Vfs::close_on_exec() { slots_.close_on_exec(); }
Result Vfs::duplicate(int fd, int target, bool exact) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  int selected;
  if (int e = slots_.duplicate_target(fd, target, exact, selected)) return {.err = e};
  if (fd == selected) return {.v0 = uint64_t(selected)};
  // Linux dup shares the open-file offset, but not per-fd flags. Acquire a
  // duplicate before committing the guest slot; failure preserves the target.
  OwnedFd copy(::fcntl(s->fd.get(), F_DUPFD_CLOEXEC, 3));
  if (copy.get() < 0) return {.err = host_error()};
  auto& dest = slots_[selected];
  if (dest.occupied() && closing_) {
    if (int e = closing_(dest.fd.get())) return {.err = e};
  }
  dest.fd.reset(copy.release()); dest.kind = s->kind; dest.duplicated_from(*s);
  dest.writable_view = s->writable_view;
  dest.tmp_backed = s->tmp_backed;
  dest.socket = s->socket;
  dest.file_id = s->file_id;
  dest.watcher_writer = s->watcher_writer;
  dest.socket_addr = s->socket_addr;
  dest.socket_bound_host = s->socket_bound_host;
  if (duplicated_) duplicated_(s->fd.get(), dest.fd.get());
  return {.v0 = uint64_t(selected)};
}
Result Vfs::control(int fd, int op, uint64_t arg) {
  if (!lookup(fd)) return {.err = d::EBADF_};
  auto& s = slots_[fd];
  switch (op) {
    case 0: return duplicate(fd, static_cast<int>(arg), false);
    case 67: {  // F_DUPFD_CLOEXEC: lowest free guest descriptor at/above arg.
      Result duplicated = duplicate(fd, static_cast<int>(arg), false);
      if (!duplicated.err) slots_[duplicated.v0].cloexec = true;
      return duplicated;
    }
    case 1: return {.v0 = s.getfd()};
    case 2:  // F_SETFD cannot revoke a guard's inheritance restrictions.
      if (s.guard.attrs) return {.err = (arg & 1) ? 0 : d::EPERM_};
      s.setfd(static_cast<int>(arg));
      return {};
    case 3: return {.v0 = s.flags};
    case 44:   // F_RDADVISE: validated and consumed by GuestService.
    case 101:  // F_SPECULATIVE_READ
    case 45:   // F_RDAHEAD
    case 48:   // F_NOCACHE
    case 55:   // F_GLOBAL_NOCACHE
      // Apply read policy only to this open file description. Never evict
      // unrelated host readers' cached pages for Darwin's no-cache controls.
      if (s.kind != Kind::File || s.socket) return {.err = d::EBADF_};
      if (op == 45 && !(s.flags & d::O_SEARCH_) &&
          (s.flags & d::O_ACCMODE_) != d::O_WRONLY_) {
        struct stat st{};
        if (!::fstat(s.fd.get(), &st) && S_ISREG(st.st_mode))
          (void)::posix_fadvise(s.fd.get(), 0, 0, arg ? POSIX_FADV_NORMAL : POSIX_FADV_RANDOM);
      }
      return {};
    case 63: return {.v0 = 4};  // F_GETPROTECTIONCLASS: class D (NSFileProtectionNone)
    case 64:  // F_SETPROTECTIONCLASS
    case 95:  // F_SETCONFINED
    case 96:  // F_GETCONFINED: no confinement
      return {};
    case 51:  // F_FULLFSYNC
    case 85:  // F_BARRIERFSYNC
      return fsync(fd);
    case 4: {
      constexpr uint32_t allowed = d::O_NONBLOCK_ | d::O_APPEND_;
      const uint32_t updated =
          (s.flags & ~allowed) | (static_cast<uint32_t>(arg) & allowed);
      if ((s.socket || s.kind == Kind::Kqueue || s.kind == Kind::Pipe) &&
          s.fd.get() >= 0) {
        int fl = ::fcntl(s.fd.get(), F_GETFL);
        if (fl >= 0) {
          if (updated & d::O_NONBLOCK_) fl |= O_NONBLOCK;
          else fl &= ~O_NONBLOCK;
          if (updated & d::O_APPEND_) fl |= O_APPEND;
          else fl &= ~O_APPEND;
          (void)::fcntl(s.fd.get(), F_SETFL, fl);
        }
      }
      const uint64_t id = s.file_id;
      for (int i = 0; i < 512; ++i) {
        auto& slot = slots_[i];
        if (slot.occupied() && id != 0 && slot.file_id == id) slot.flags = updated;
      }
      if (id == 0) s.flags = updated;
      return {};
    }
    default: return {.err = d::EINVAL_};
  }
}
int Vfs::attach_file_signature(int fd, uint64_t slice_offset, uint64_t blob_offset,
                               uint64_t blob_size, codesign::AttachedSignature& out) {
  const auto* s = lookup(fd);
  // XNU F_ADDFILESIGS* accepts only vnode descriptors (DTYPE_VNODE); guest
  // sockets are also represented as Kind::File with socket=true.
  if (!s || s->kind != Kind::File || s->socket) return d::EBADF_;
  return codesign::verify_attached_signature(s->fd.get(), slice_offset,
                                             blob_offset, blob_size, out);
}
void Vfs::set_main_executable(const std::string& path) {
  main_signature_ = {};
  main_signature_valid_ = false;
  main_executable_.clear();
  std::string full;
  if (full_path(d::AT_FDCWD_, path, full) != 0) return;
  main_executable_ = std::move(full);
  OwnedFd node;
  if (pin(main_executable_, 0, false, node) != 0) return;
  // Like F_GETPATH, report the resolved guest vnode, not the host path or argv[0].
  std::string resolved;
  if (relative_path(node.get(), resolved) == 0) main_executable_ = std::move(resolved);
  OwnedFd file(::open(procfd(node.get()).c_str(), O_RDONLY | O_CLOEXEC));
  if (file.get() < 0) return;
  codesign::AttachedSignature signature;
  if (codesign::probe_macho_signature(file.get(), signature) == 0) {
    main_signature_ = signature;
    main_signature_valid_ = true;
  }
}
bool Vfs::register_gpu_driver(int host_fd) {
  codesign::AttachedSignature signature;
  if (codesign::probe_macho_signature(host_fd, signature) != 0) return false;
  std::memcpy(driver_cdhash_, signature.cdhash, sizeof driver_cdhash_);
  driver_hash_type_ = signature.hash_type;
  return true;
}
int Vfs::check_library_validation(int fd, int64_t slice_offset,
                                  std::string& message) const {
  const auto* s = lookup(fd);
  if (!s || s->kind != Kind::File || s->socket) return d::EBADF_;
  if (slice_offset < 0) return d::EINVAL_;
  // XNU cs_require_lv()/csproc_forced_lv(): a process enforces library
  // validation when its own signature carries CS_REQUIRE_LV/CS_FORCED_LV.
  // Platform-signed macOS processes also enforce it; ad-hoc/unsigned
  // processes (no LV flags) do not.
  bool caller_requires_lv = true;
  bool caller_disables_lv = false;
  if (main_signature_valid_) {
    constexpr uint32_t kCsRequireLv = 0x2000;
    constexpr uint32_t kCsForcedLv = 0x10;
    caller_requires_lv =
        (main_signature_.flags & (kCsRequireLv | kCsForcedLv)) != 0 ||
        (main_signature_.platform != 0 && main_signature_.has_cms);
    caller_disables_lv = main_signature_.disable_library_validation;
  }
  // An explicitly signed disable-library-validation entitlement does not make
  // unsigned libraries valid; it only bypasses the Team ID comparison below.
  // Keep signature verification in force for this caller.
  if (!caller_requires_lv && !caller_disables_lv) return 0;
  codesign::AttachedSignature target;
  const int verified = codesign::verify_macho_signature(
      s->fd.get(), static_cast<uint64_t>(slice_offset), target);
  if (verified == d::ENOENT_) {
    message = "no code signature";
    return d::EPERM_;
  }
  if (verified != 0) {
    message = "invalid code signature";
    return d::EPERM_;
  }
  if (caller_disables_lv) return 0;
  // Apple platform-signed images are permitted in any process, matching
  // AMFI's platform-library rule.
  if (target.platform != 0 && target.has_cms) return 0;
  // A Cider-provided driver is not an Apple platform binary. Its signed
  // pages must validate above and match the exact slice approved at boot.
  if (driver_hash_type_ && target.hash_type == driver_hash_type_ &&
      std::memcmp(driver_cdhash_, target.cdhash, sizeof driver_cdhash_) == 0)
    return 0;
  // Hardened-runtime processes may load libraries signed by the same Team ID.
  if (main_signature_valid_ && main_signature_.team_id[0] != '\0' &&
      std::strcmp(main_signature_.team_id, target.team_id) == 0)
    return 0;
  message = "mapping process and mapped file (non-platform) have different Team IDs";
  return d::EPERM_;
}
int Vfs::chdir(int at, const std::string& name) {
  std::string path;
  if (int e = full_path(at, name, path)) return e;
  OwnedFd dir;
  if (int e = pin(path, O_DIRECTORY, false, dir)) return e;
  if (int e = pinned_access(dir.get(), X_OK, true)) return e;
  cwd_.reset(dir.release());
  return 0;
}
int Vfs::fchdir(int fd) {
  const auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  struct stat st{};
  if (::fstat(s->fd.get(), &st)) return host_error();
  if (s->kind != Kind::File || !S_ISDIR(st.st_mode)) return d::ENOTDIR_;
  if (int e = pinned_access(s->fd.get(), X_OK, true)) return e;
  int copy = ::fcntl(s->fd.get(), F_DUPFD_CLOEXEC, 3);
  if (copy < 0) return host_error();
  cwd_.reset(copy); return 0;
}
int Vfs::stat(int at, const std::string& name, bool follow, struct stat& out) const {
  return statat(at, name, follow ? 0 : d::AT_SYMLINK_NOFOLLOW_, out);
}
int Vfs::statat(int at, const std::string& name, uint32_t flags,
                struct stat& out, uint32_t* file_flags) const {
  if (flags & ~d::AT_STAT_FLAGS_) return d::EINVAL_;
  // AT_FDONLY records the descriptor itself; AT_FDCWD is not a descriptor.
  if (flags & 0x400u /*AT_FDONLY*/) {
    if (at == d::AT_FDCWD_) return d::EBADF_;
    return fstat(at, out, file_flags);
  }
  const bool nofollow_any = (flags & d::AT_SYMLINK_NOFOLLOW_ANY_) != 0;
  const bool nofollow = nofollow_any || (flags & d::AT_SYMLINK_NOFOLLOW_) != 0;
  if ((flags & 0x2000u /*AT_RESOLVE_BENEATH*/) &&
      (name.empty() || name.front() == '/' || !no_parent_component(name))) return d::EXDEV_;
  std::string path;
  if (int e = full_path(at, name, path)) return e;
  {
    std::string host_view;
    const int view = launchd_view(path, host_view);
    if (view < 0) return d::ENOENT_;
    if (view > 0) {
      if (file_flags) *file_flags = 0;
      if (nofollow) {
        if (::lstat(host_view.c_str(), &out) < 0) return host_error();
      } else if (::stat(host_view.c_str(), &out) < 0) {
        return host_error();
      }
      out.st_dev = static_cast<dev_t>(identity_mount_of(path).fsid);
      return 0;
    }
  }
  OwnedFd pinned;
  if (nofollow_any) {
    if (int e = pin_nofollow_any(path, pinned)) return e;
  } else if (int e = pin(path, nofollow ? O_NOFOLLOW : 0, false, pinned)) {
    return e;
  }
  if (::fstat(pinned.get(), &out) < 0) return host_error();
  if (file_flags) *file_flags = guest_metadata(pinned.get(), out);
  out.st_dev = static_cast<dev_t>(identity_mount_of(path).fsid);
  return 0;
}
int Vfs::fstat(int fd, struct stat& out, uint32_t* file_flags) const {
  auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  if (::fstat(s->fd.get(), &out) < 0) return host_error();
  if (file_flags) *file_flags = s->kind == Kind::File ? guest_metadata(s->fd.get(), out) : 0;
  std::string guest_path;
  if (getpath(fd, guest_path) == 0 && !guest_path.empty())
    out.st_dev = static_cast<dev_t>(identity_mount_of(guest_path).fsid);
  return 0;
}
int Vfs::access(int at, const std::string& name, int mode, uint32_t flags) const {
  if ((mode & ~7) || (flags & ~kAccessFlags)) return d::EINVAL_;
  const bool beneath = flags & 0x2000u;  // AT_RESOLVE_BENEATH
  if (beneath && (name.empty() || name.front() == '/' || !no_parent_component(name)))
    return d::EXDEV_;
  std::string path;
  if (int e = full_path(at, name, path)) return e;
  const bool no_links = flags & d::AT_SYMLINK_NOFOLLOW_ANY_;
  const bool as_dir = path.back() == '/';
  const bool link_itself = !as_dir && (no_links || (flags & d::AT_SYMLINK_NOFOLLOW_));
  const int path_flags = as_dir ? O_DIRECTORY : (link_itself ? O_NOFOLLOW : 0);
  std::string host_view;
  const int view = launchd_view(path, host_view);
  if (view < 0) return d::ENOENT_;
  OwnedFd pinned;
  if (view > 0) {
    if (mode & W_OK) return d::EROFS_;
    if (!no_parent_component(path)) return d::EACCES_;
    pinned.reset(::open(host_view.c_str(), O_PATH | O_CLOEXEC | path_flags));
    if (pinned.get() < 0) return host_error();
  } else if (beneath && !tmp_suffix(path) && !device(kind(path))) {
    // A relative symlink can also escape the starting directory. Anchor the
    // lookup at the validated dirfd rather than just checking the spelling.
    const int base = at == d::AT_FDCWD_ ? (cwd_.get() < 0 ? root_ : cwd_.get())
                                        : lookup(at)->fd.get();
    if (base < 0) return d::ENOENT_;
    open_how how{};
    how.flags = O_PATH | O_CLOEXEC | path_flags;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    if (no_links) how.resolve |= RESOLVE_NO_SYMLINKS;
    pinned.reset(static_cast<int>(::syscall(SYS_openat2, base, name.c_str(), &how, sizeof(how))));
    if (pinned.get() < 0) return host_error();
  } else if (no_links && link_itself) {
    if (int e = pin_nofollow_any(path, pinned)) return e;
  } else if (int e = pin(path, path_flags, no_links, pinned)) {
    return e;
  }
  if ((mode & W_OK) && kind(path) != Kind::Null && !tmp_suffix(path) && !writable_root_)
    return d::EROFS_;
  if (link_itself) {
    struct stat st{};
    if (::fstat(pinned.get(), &st)) return host_error();
    if (S_ISLNK(st.st_mode)) return 0;
  }
  return pinned_access(pinned.get(), mode, flags & d::AT_EACCESS_);
}
Result Vfs::readlink(int at, const std::string& name, char* buf, size_t n) const {
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  OwnedFd pinned;
  if (int e = pin(path, O_NOFOLLOW, false, pinned)) return {.err = e};
  struct stat st{};
  if (::fstat(pinned.get(), &st)) return {.err = host_error()};
  if (!S_ISLNK(st.st_mode)) return {.err = d::EINVAL_};
  return host_result(::readlinkat(pinned.get(), "", buf, n));
}
int Vfs::check_io(int fd, bool writing, const uint64_t* guard_id) const {
  const auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  if (guard_id) {
    if (int e = s->guard.check(Guard::Write, guard_id)) return e;
  }
  if (s->flags & d::O_SEARCH_) return d::EBADF_;
  const auto mode = s->flags & d::O_ACCMODE_;
  if (writing && mode == d::O_RDONLY_)
    return s->kind == Kind::File && !s->writable_view && !s->guard.attrs ? d::EROFS_ : d::EBADF_;
  if (!writing && mode == d::O_WRONLY_) return d::EBADF_;
  return writing && !guard_id ? s->guard.check(Guard::Write) : 0;
}
int Vfs::backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const {
  if (!host_fd_out || !file_size_out) return d::EINVAL_;
  *host_fd_out = -1;
  *file_size_out = 0;
  const auto* s = lookup(guest_fd);
  if (!s || (s->flags & d::O_SEARCH_)) return d::EBADF_;
  if (s->kind != Kind::File) return d::ENODEV_;
  const uint32_t access = s->flags & d::O_ACCMODE_;
  const bool read_write = access == d::O_RDWR_ && s->writable_view;
  if (access != d::O_RDONLY_ && !read_write) return d::EACCES_;
  struct stat st{};
  if (::fstat(s->fd.get(), &st) < 0) return host_error();
  if (!S_ISREG(st.st_mode)) return d::ENODEV_;
  // Check the actual open-file mode as well as the guest's stored flags.
  const int mode = ::fcntl(s->fd.get(), F_GETFL);
  if (mode < 0) return host_error();
  if ((mode & O_PATH) || (mode & O_ACCMODE) != (read_write ? O_RDWR : O_RDONLY))
    return d::EACCES_;
  if (st.st_size < 0) return d::EIO_;
  // dup cannot drop write access. Reopen the pinned inode, not its guest
  // path (possibly renamed/unlinked); Guest::map_file snapshots it via pread.
  const int copy = read_write ? ::open(procfd(s->fd.get()).c_str(), O_RDONLY | O_CLOEXEC)
                              : ::fcntl(s->fd.get(), F_DUPFD_CLOEXEC, 3);
  if (copy < 0) return host_error();
  *host_fd_out = copy;
  *file_size_out = static_cast<uint64_t>(st.st_size);
  return 0;
}

Result Vfs::read(int fd, void* buf, size_t n, const int64_t* offset, bool try_pipe) {
  if (int e = check_io(fd, false)) return {.err = e};
  int h = slots_[fd].fd.get();
  if (try_pipe && !offset && n && slots_[fd].kind == Kind::Pipe) {
    // Another reader can drain a pipe between poll and read. A separate
    // open file description makes the read itself nonblocking without
    // changing flags inherited by dup, fork, or a native consumer.
    OwnedFd reader(::open(procfd(h).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (reader.get() < 0) return {.err = host_error()};
    return host_result(::read(reader.get(), buf, n));
  }
  return host_result(offset ? ::pread(h, buf, n, *offset) : ::read(h, buf, n));
}
Result Vfs::write(int fd, const void* buf, size_t n, const int64_t* offset,
                  const uint64_t* guard_id) {
  if (int e = check_io(fd, true, guard_id)) return {.err = e};
  auto& s = slots_[fd];
  if (s.tmp_backed) {
    if (!tmp_still_isolated()) return {.err = d::EACCES_};
    struct stat st{};
    if (::fstat(s.fd.get(), &st)) return {.err = host_error()};
    if (!S_ISREG(st.st_mode) || !safe_tmp_inode(st)) return {.err = d::EACCES_};
  }
  if (offset) {
    if (!s.writable_view || (s.flags & d::O_APPEND_)) return {.err = d::ENOTSUP_};
    return host_result(::pwrite(s.fd.get(), buf, n, *offset));
  }
  return host_result(::write(s.fd.get(), buf, n));
}
Result Vfs::direntries(int fd, uint8_t* out, size_t n, int64_t* base) {
  auto* s = lookup(fd);
  if (!s || (s->flags & d::O_SEARCH_)) return {.err = d::EBADF_};
  if (s->kind != Kind::File) return {.err = d::ENOTDIR_};
  struct stat st{};
  if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
  if (!S_ISDIR(st.st_mode)) return {.err = d::ENOTDIR_};
  int e = 0;
  int64_t count = idroid::bsd_fd::getdirentries64(s->fd.get(), out, n, base, &e);
  return count < 0 ? Result{.err = e} : Result{.v0 = uint64_t(count)};
}

namespace {
using cider::upstream::bsd_abi::DirItem;
using cider::upstream::bsd_abi::parse_dirent;

std::optional<uint32_t> child_count(int pinned) {
  OwnedFd dir(::open(procfd(pinned).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (dir.get() < 0) return std::nullopt;
  std::array<uint8_t, 8192> batch;
  uint32_t count = 0;
  for (;;) {
    const long n = ::syscall(SYS_getdents64, dir.get(), batch.data(), batch.size());
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return std::nullopt;
    if (n == 0) return count;
    size_t pos = 0;
    while (pos < static_cast<size_t>(n)) {
      size_t len = 0;
      DirItem item{};
      if (!parse_dirent(batch.data() + pos, static_cast<size_t>(n) - pos, item, len))
        return std::nullopt;
      pos += len;
      if (item.name != "." && item.name != ".." && ++count > 100000)
        return std::nullopt;  // optional attribute, no unbounded extra walk
    }
  }
}

using bsd_abi::kAttrCmnKnown;
using bsd_abi::kAttrDirKnown;
using bsd_abi::kAttrFileKnown;
constexpr uint32_t kAttrCmnExtKnown = 0x2f4u;     // RELPATH, LINKID, NOFIRMLINKPATH, REALDEVID, REALFSID, EXT_FLAGS
constexpr uint64_t kFsoptNoFollow = 0x1;
constexpr uint64_t kFsoptReportFullsize = 0x4;
constexpr uint64_t kFsoptPackInvalid = 0x8;
constexpr uint64_t kFsoptCmnExtended = 0x20;
constexpr uint64_t kFsoptNoFollowAny = 0x800;
constexpr uint64_t kFsoptResolveBeneath = 0x1000;
// Matches the known option bits accepted by validate_bulk_request in file_abi.h.
constexpr uint64_t kAttrKnownOptions =
    0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x200 | 0x800 | 0x1000;
// Upper bound for a single non-bulk attrlist record. The longest fields are
// bounded by the guest path limit (1024) and there are at most four such
// references, so 16 KiB comfortably holds every supported record.
constexpr size_t kAttrRecordMax = 16u << 10;

int validate_attrlist_request(const AttrList& attrs, uint64_t options, bool allow_volume) {
  if (attrs.bitmapcount != 5 || attrs.reserved) return d::EINVAL_;
  if (options & 0x40) return d::ENOTSUP_;  // FSOPT_LIST_SNAPSHOT: no snapshots here
  if (options & ~kAttrKnownOptions) return d::EINVAL_;
  if (attrs.common & ~(kAttrCmnKnown | 0x80000000u)) return d::EINVAL_;
  if (attrs.vol) {
    if (!allow_volume || attrs.dir || attrs.file || attrs.fork) return d::EINVAL_;
  }
  if (attrs.dir & ~kAttrDirKnown) return d::EINVAL_;
  if (attrs.file & ~kAttrFileKnown) return d::EINVAL_;
  if (options & kFsoptCmnExtended) {
    if (attrs.fork & ~kAttrCmnExtKnown) return d::EINVAL_;
  } else if (attrs.fork) {
    return d::EINVAL_;  // legacy fork attributes are not implemented
  }
  return 0;
}
}  // namespace

Result Vfs::pack_getattrlist(const std::string& guest_path_in, int node_fd,
                             const AttrList& attrs, uint64_t options, uint8_t* out,
                             size_t cap, size_t* written) const {
  if (!written || (cap && !out)) return {.err = d::EFAULT_};
  *written = 0;
  if (int e = validate_attrlist_request(attrs, options, volume_attr_pack_ != nullptr)) return {.err = e};
  if (attrs.vol) {
    if (!volume_attr_pack_) return {.err = d::EINVAL_};
    struct stat root_st{}, node_st{};
    // Volume attributes describe the virtual root volume for any vnode the
    // VFS exposes, not only the root directory. XNU getvolattrlist is valid on
    // ordinary files too; launchd's private LaunchDaemons view and sandbox
    // profile view can live on a different host device, but still belong to
    // this virtual guest root volume.
    if (root_ < 0 || ::fstat(root_, &root_st) != 0 || ::fstat(node_fd, &node_st) != 0)
      return {.err = d::EINVAL_};
    const uint64_t pack_options = options & (kFsoptReportFullsize | kFsoptPackInvalid);
    const int err = volume_attr_pack_(attrs, pack_options, out, cap, written);
    return {.err = err};
  }
  const std::string guest_path = guest_path_in.empty() ? "/" : guest_path_in;

  struct stat st{};
  if (::fstat(node_fd, &st)) return {.err = host_error()};
  using cider::upstream::bsd_abi::FileMetadata;
  using cider::upstream::bsd_abi::common_attr_size;
  using cider::upstream::bsd_abi::vnode_type;
  FileMetadata meta;
  const uint32_t flags = guest_metadata(node_fd, st, attrs.common);
  d::stat_from_linux(st, &meta.stat);
  meta.stat.flags = flags;
  meta.stat.dev = identity_mount_of(guest_path).fsid;
  meta.link_count = static_cast<uint32_t>(st.st_nlink);
  meta.birthtime_valid = true;
  struct statx sx{};
  const bool have_sx =
      ::statx(node_fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
              STATX_BASIC_STATS | STATX_BTIME, &sx) == 0;
  if (have_sx && (sx.stx_mask & STATX_BTIME)) {
    meta.stat.birthtime = {sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec};
  }
  meta.flags_valid = true;
  if (have_sx) {
    // Report host restrictions without changing them, as getattrlistbulk does.
    if (sx.stx_attributes & STATX_ATTR_NODUMP) meta.stat.flags |= 1;
    if (sx.stx_attributes & STATX_ATTR_IMMUTABLE) meta.stat.flags |= 0x00020000;
    if (sx.stx_attributes & STATX_ATTR_APPEND) meta.stat.flags |= 0x00040000;
  }

   const bool is_dir = S_ISDIR(st.st_mode);
   const bool is_link = S_ISLNK(st.st_mode);
   meta.ext_flags = cider::upstream::bsd_abi::sealed_system_path(guest_path)
                        ? 0
                        : 0x20u;  // EF_IS_SYNTHETIC (outside sealed system root)
   const uint32_t common_requested = attrs.common & 0x7fffffffu;
  if (!is_link && (common_requested & 0x200000u /*USERACCESS*/)) {
    uint32_t access = 0;
    for (int mode : {R_OK, X_OK, W_OK})
      if ((mode != W_OK || tmp_suffix(guest_path) || writable_root_) &&
          !::syscall(SYS_faccessat2, node_fd, "", mode, AT_EMPTY_PATH | AT_EACCESS))
        access |= mode;
    meta.user_access = access;
  }
  std::optional<uint32_t> nchildren;
  if (is_dir && (attrs.dir & 2u)) nchildren = child_count(node_fd);

  const bool returned = (attrs.common & 0x80000000u) != 0;
  const bool pack_invalid = (options & kFsoptPackInvalid) != 0;
  const bool error_requested = (attrs.common & 0x20000000u) != 0;
  const bool error_packed = error_requested && (!returned || pack_invalid);
  uint32_t common = common_requested;
  if (error_requested && !error_packed) common &= ~0x20000000u;
  const uint32_t dir = is_dir ? (attrs.dir & kAttrDirKnown) : 0;
  const uint32_t file = is_dir ? 0 : (attrs.file & kAttrFileKnown);
  const uint32_t fork = (options & kFsoptCmnExtended) ? (attrs.fork & kAttrCmnExtKnown) : 0;

  auto common_present = [&](unsigned bit) {
    if (bit == 29) return error_packed;
    if (bit == 21) return !is_link;
    return true;
  };
  auto dir_present = [&](unsigned bit) {
    return bit != 1 || nchildren.has_value();
  };
  auto file_present = [&](unsigned bit) { return bit != 11; };
  auto ext_present = [&](unsigned bit) {
    return bit == 2 || bit == 4 || bit == 5 || bit == 6 || bit == 7 || bit == 9;
  };
  constexpr uint8_t kDirSize[6] = {4, 4, 4, 8, 4, 8};
  constexpr uint8_t kFileSize[14] = {4, 8, 8, 4, 4, 4, 4, 4, 8, 8, 8, 0, 8, 8};
  constexpr uint8_t kExtSize[13] = {0, 0, 8, 8, 8, 8, 4, 8, 8, 8, 8, 8, 4};
  auto padded4 = [](size_t n) { return (n + 3) & ~size_t(3); };

  size_t fixed = 4 + (returned ? 20 : 0);
  uint32_t packed_common = 0, packed_dir = 0, packed_file = 0, packed_fork = 0;
  for (unsigned bit = 0; bit < 31; ++bit) {
    if (!(common & (1u << bit))) continue;
    if (common_present(bit)) {
      fixed += (common_attr_size(bit) + 3) & ~size_t(3);
      packed_common |= 1u << bit;
    } else if (pack_invalid) {
      fixed += (common_attr_size(bit) + 3) & ~size_t(3);
    }
  }
  for (unsigned bit = 0; bit < 6; ++bit) {
    if (!(dir & (1u << bit))) continue;
    if (dir_present(bit)) packed_dir |= 1u << bit;
    else if (!pack_invalid) continue;
    fixed += (kDirSize[bit] + 3) & ~size_t(3);
  }
  for (unsigned bit = 0; bit < 14; ++bit) {
    if (!(file & (1u << bit))) continue;
    if (file_present(bit)) packed_file |= 1u << bit;
    else if (!pack_invalid) continue;
    fixed += (kFileSize[bit] + 3) & ~size_t(3);
  }
  for (unsigned bit = 2; bit < 13; ++bit) {
    if (!(fork & (1u << bit))) continue;
    if (ext_present(bit)) packed_fork |= 1u << bit;
    else if (!pack_invalid) continue;
    fixed += (kExtSize[bit] + 3) & ~size_t(3);
  }

  std::string_view name;
  const size_t slash = guest_path.rfind('/');
  if (slash != std::string::npos && slash + 1 < guest_path.size())
    name = std::string_view(guest_path).substr(slash + 1);
  else
    name = guest_path;
  size_t var = 0;
  if (common & 1u) var += padded4(name.size() + 1);
  if (common & (1u << 27)) var += padded4(guest_path.size() + 1);
  if (fork & (1u << 2)) var += padded4(guest_path.size() + 1);
  if (fork & (1u << 5)) var += padded4(guest_path.size() + 1);
  const size_t required = fixed + var;
  if (required > kAttrRecordMax) return {.err = d::EOVERFLOW_};

  const size_t write_cap = std::min(required, cap);
  bool overflow = false;
  size_t fixed_pos = 4;
  size_t var_pos = fixed;
  auto put = [&](const void* data, size_t n) {
    if (fixed_pos + n <= write_cap) {
      std::memcpy(out + fixed_pos, data, n);
    } else {
      overflow = true;
    }
    fixed_pos += (n + 3) & ~size_t(3);
  };
  auto put32 = [&](uint32_t v) { put(&v, 4); };
  auto put64 = [&](uint64_t v) { put(&v, 8); };
  auto put_time = [&](const d::timespec_& ts) {
    const int64_t pair[2] = {ts.sec, ts.nsec};
    put(pair, 16);
  };
  auto put_ref = [&](std::string_view text, uint32_t len) {
    const int32_t off = static_cast<int32_t>(var_pos - fixed_pos);
    const uint32_t pair[2] = {static_cast<uint32_t>(off), len};
    if (fixed_pos + 8 <= write_cap) {
      std::memcpy(out + fixed_pos, pair, 8);
    } else {
      overflow = true;
    }
    fixed_pos += 8;
    if (len) {
      if (var_pos + len <= write_cap) {
        const size_t text_bytes = std::min<size_t>(text.size(), len);
        if (text_bytes) std::memcpy(out + var_pos, text.data(), text_bytes);
        if (text_bytes < len) std::memset(out + var_pos + text_bytes, 0, len - text_bytes);
      } else {
        overflow = true;
      }
      var_pos += padded4(len);
    }
  };

  if (returned) {
    const uint32_t sets[5] = {packed_common | 0x80000000u, 0, packed_dir,
                              packed_file, packed_fork};
    put(sets, sizeof(sets));
  }
  if (error_packed) put32(0);
  const uint32_t dev = static_cast<uint32_t>(meta.stat.dev);
  const uint32_t fsid[2] = {dev, 0x1a};
  const uint64_t size = meta.stat.size >= 0 ? static_cast<uint64_t>(meta.stat.size) : 0;
  const uint64_t blocks =
      meta.stat.blocks >= 0 &&
              static_cast<uint64_t>(meta.stat.blocks) <= UINT64_MAX / 512
          ? static_cast<uint64_t>(meta.stat.blocks) * 512
          : 0;
  uint64_t parent_ino = 1;
  if (guest_path != "/" && (common & (0x80u | 0x4000000u))) {
    const size_t ps = guest_path.rfind('/');
    const std::string parent =
        ps == std::string::npos || ps == 0 ? "/" : guest_path.substr(0, ps);
    OwnedFd parent_fd;
    if (pin(parent, O_DIRECTORY, false, parent_fd) == 0) {
      struct stat pst{};
      if (::fstat(parent_fd.get(), &pst) == 0) parent_ino = pst.st_ino;
    }
  }

  for (unsigned bit = 0; bit < 31; ++bit) {
    if (!(common & (1u << bit)) || bit == 29) continue;
    if (!common_present(bit)) {
      if (pack_invalid) fixed_pos += (common_attr_size(bit) + 3) & ~size_t(3);
      continue;
    }
    switch (bit) {
      case 0: put_ref(name, static_cast<uint32_t>(name.size() + 1)); break;
      case 1: put32(dev); break;
      case 2: put(fsid, sizeof(fsid)); break;
      case 3: put32(vnode_type(meta.stat.mode)); break;
      case 4: put32(0); break;  // no claimed native filesystem tag
      case 5: case 6: put64(meta.stat.ino); break;
      case 7: put64(parent_ino); break;
      case 8: put32(0x08000100); break;  // UTF-8 text encoding, as getattrlistbulk
      case 9: put_time(meta.stat.birthtime); break;
      case 10: put_time(meta.stat.mtime); break;
      case 11: put_time(meta.stat.ctime); break;
      case 12: put_time(meta.stat.atime); break;
      case 13: { const uint8_t z[16] = {}; put(z, sizeof(z)); break; }
      case 14: { const uint8_t z[32] = {}; put(z, sizeof(z)); break; }
      case 15: put32(meta.stat.uid); break;
      case 16: put32(meta.stat.gid); break;
      case 17: put32(meta.stat.mode & 0177777); break;
      case 18: put32(meta.stat.flags); break;
      case 19: put32(0); break;  // generation count
      case 20: put32(0); break;  // document id
      case 21: put32(meta.user_access); break;
      case 22: put_ref({}, 0); break;  // no ACL
      case 23: case 24: { const uint8_t z[16] = {}; put(z, sizeof(z)); break; }
      case 25: put64(meta.stat.ino); break;
      case 26: put64(parent_ino); break;
      case 27: put_ref(guest_path, static_cast<uint32_t>(guest_path.size() + 1)); break;
      case 28: put_time(meta.stat.ctime); break;  // ADDEDTIME fallback
      case 30: put32(4); break;  // DATA_PROTECT_FLAGS: class D (none)
      default: break;
    }
  }
  for (unsigned bit = 0; bit < 6; ++bit) {
    if (!(dir & (1u << bit))) continue;
    if (!dir_present(bit)) {
      if (pack_invalid) fixed_pos += (kDirSize[bit] + 3) & ~size_t(3);
      continue;
    }
    switch (bit) {
      case 0: put32(meta.link_count); break;
      case 1: put32(*nchildren); break;
      case 2: put32(guest_path == "/" ? 1u : 0u); break;
      case 3: put64(blocks); break;
      case 4: put32(static_cast<uint32_t>(meta.stat.blksize)); break;
      case 5: put64(size); break;
      default: break;
    }
  }
  for (unsigned bit = 0; bit < 14; ++bit) {
    if (!(file & (1u << bit))) continue;
    if (!file_present(bit)) {
      if (pack_invalid) fixed_pos += (kFileSize[bit] + 3) & ~size_t(3);
      continue;
    }
    switch (bit) {
      case 0: put32(meta.link_count); break;
      case 1: case 9: put64(size); break;
      case 2: case 10: put64(blocks); break;
      case 3: case 4: put32(static_cast<uint32_t>(meta.stat.blksize)); break;
      case 5: put32(static_cast<uint32_t>(meta.stat.rdev)); break;
      case 6: put32(0); break;
      case 7: put32(1); break;
      case 8: put_ref({}, 0); break;
      case 12: case 13: put64(0); break;
      default: break;
    }
  }
  for (unsigned bit = 2; bit < 13; ++bit) {
    if (!(fork & (1u << bit))) continue;
    if (!ext_present(bit)) {
      if (pack_invalid) fixed_pos += (kExtSize[bit] + 3) & ~size_t(3);
      continue;
    }
    switch (bit) {
      case 2: put_ref(guest_path, static_cast<uint32_t>(guest_path.size() + 1)); break;
      case 4: put64(meta.stat.ino); break;
      case 5: put_ref(guest_path, static_cast<uint32_t>(guest_path.size() + 1)); break;
       case 6: put32(dev); break;
       case 7: put(fsid, sizeof(fsid)); break;
       case 9: put64(meta.ext_flags); break;
       default: break;
    }
  }
  if (fixed_pos != fixed || var_pos != required) return {.err = d::EIO_};
  if (cap >= 4) {
    const uint32_t total = static_cast<uint32_t>(
        overflow && !(options & kFsoptReportFullsize) ? cap : required);
    std::memcpy(out, &total, 4);
    *written = std::min(required, cap);
  } else {
    *written = 0;
  }
  return {};
}

Result Vfs::getattrlist(int at, const std::string& name, const AttrList& attrs,
                        uint64_t options, uint8_t* out, size_t cap,
                        size_t* written) const {
  if (!written || (cap && !out)) return {.err = d::EFAULT_};
  *written = 0;
  if (int e = validate_attrlist_request(attrs, options, volume_attr_pack_ != nullptr)) return {.err = e};
  if (options & kFsoptResolveBeneath) return {.err = d::ENOTSUP_};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  {
    std::string host_view;
    const int view = launchd_view(path, host_view);
    if (view < 0) return {.err = d::ENOENT_};
    if (view > 0) {
      OwnedFd node(::open(host_view.c_str(), O_PATH | O_CLOEXEC));
      if (node.get() < 0) return {.err = host_error()};
      return pack_getattrlist(path, node.get(), attrs, options, out, cap, written);
    }
  }
  const bool dir_only = !path.empty() && path.back() == '/';
  const bool no_links = (options & kFsoptNoFollowAny) != 0;
  const bool follow = dir_only || !(options & (kFsoptNoFollow | kFsoptNoFollowAny));
  OwnedFd node;
  int e = 0;
  if (no_links && !follow) e = pin_nofollow_any(path, node);
  else if (no_links) e = pin(path, 0, true, node);
  else e = pin(path, follow ? 0 : O_NOFOLLOW, false, node);
  if (e) return {.err = e};
  std::string guest_path;
  if (relative_path(node.get(), guest_path) != 0 || guest_path.empty())
    guest_path = path;
  return pack_getattrlist(guest_path, node.get(), attrs, options, out, cap, written);
}

Result Vfs::fgetattrlist(int fd, const AttrList& attrs, uint64_t options,
                         uint8_t* out, size_t cap, size_t* written) const {
  if (!written || (cap && !out)) return {.err = d::EFAULT_};
  *written = 0;
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (int e = validate_attrlist_request(attrs, options, volume_attr_pack_ != nullptr)) return {.err = e};
  std::string guest_path;
  if (int e = getpath(fd, guest_path)) return {.err = e};
  return pack_getattrlist(guest_path, s->fd.get(), attrs, options, out, cap, written);
}

Result Vfs::getattrlistbulk(int fd, const AttrList& attrs, uint64_t options,
                            uint8_t* out, size_t cap, size_t* written) const {
  if (!written || !out) return {.err = d::EFAULT_};
  *written = 0;
  const auto* slot = lookup(fd);
  if (!slot || (slot->flags & d::O_SEARCH_)) return {.err = d::EBADF_};
  if (slot->kind != Kind::File) return {.err = d::ENOTDIR_};
  struct stat parent{};
  if (::fstat(slot->fd.get(), &parent)) return {.err = host_error()};
  if (!S_ISDIR(parent.st_mode)) return {.err = d::ENOTDIR_};
  if ((slot->flags & d::O_ACCMODE_) == d::O_WRONLY_) return {.err = d::EBADF_};
  if (int e = cider::upstream::bsd_abi::validate_bulk_request(attrs, options))
    return {.err = e};

  std::string path;
  if (int e = getpath(fd, path)) return {.err = e};
  if (path != "/") path += '/';
  const size_t prefix = path.size();
  const int host = slot->fd.get();
  off_t start = ::lseek(host, 0, SEEK_CUR);
  if (start < 0) return {.err = host_error()};
  // Roll back the open-file cursor on validation/packing/allocation failure.
  // Dup aliases share the same host open-file description automatically.
  struct Cursor {
    int fd;
    off_t original;
    bool committed = false;
    ~Cursor() { if (!committed) (void)::lseek(fd, original, SEEK_SET); }
  } cursor{host, start};
  off_t consumed = start;
  uint64_t count = 0;
  size_t used = 0;
  auto finish = [&](int error, bool eof) -> Result {
    if (!count && !eof) return {.err = error ? error : d::ERANGE_};
    if (::lseek(host, consumed, SEEK_SET) < 0) return {.err = host_error()};
    cursor.committed = true;
    *written = used;
    return {.v0 = count};
  };

  cider::upstream::bsd_abi::AttrRecord record;
  std::array<uint8_t, 8192> batch;
  for (;;) {
    long n = ::syscall(SYS_getdents64, host, batch.data(), batch.size());
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return finish(host_error(), false);
    if (!n) return finish(0, true);
    size_t pos = 0;
    while (pos < static_cast<size_t>(n)) {
      DirItem entry{};
      size_t len = 0;
      if (!parse_dirent(batch.data() + pos, static_cast<size_t>(n) - pos, entry, len))
        return finish(d::EIO_, false);
      pos += len;
      if (entry.name == "." || entry.name == "..") { consumed = entry.next; continue; }
      path.resize(prefix);
      path.append(entry.name);
      struct stat st{};
      struct statx sx{};
      uint32_t access = 0;
      std::optional<uint32_t> nchildren;
      OwnedFd item;
      int e = path.size() >= 1024 ? d::ENAMETOOLONG_ : pin(path, O_NOFOLLOW,
                                                         options & 0x800, item);
      if (!e && ::fstat(item.get(), &st)) e = host_error();
      // Metadata of device nodes outside the supported VFS is not exposed.
      if (!e && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
        e = d::EACCES_;
      if (!e) {
        if ((attrs.dir & 2) && S_ISDIR(st.st_mode)) nchildren = child_count(item.get());
        if (attrs.common & (0x200 | 0x40000))
          (void)::statx(item.get(), "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
                        STATX_BASIC_STATS | STATX_BTIME, &sx);
        if ((attrs.common & 0x200000) && !S_ISLNK(st.st_mode)) {
          for (int mode : {R_OK, X_OK, W_OK})
            if ((mode != W_OK || tmp_suffix(path) || writable_root_) &&
                !::syscall(SYS_faccessat2, item.get(), "", mode, AT_EMPTY_PATH | AT_EACCESS))
              access |= mode;
        }
      }
      cider::upstream::bsd_abi::FileMetadata metadata;
      if (!e) {
        const uint32_t flags = guest_metadata(item.get(), st, attrs.common);
        d::stat_from_linux(st, &metadata.stat);
        metadata.stat.flags = flags;
        metadata.stat.dev = identity_mount_of(path).fsid;
        metadata.link_count = static_cast<uint32_t>(st.st_nlink);
        metadata.user_access = access;
        metadata.nchildren = nchildren;
        metadata.birthtime_valid = (sx.stx_mask & STATX_BTIME) != 0;
        if (metadata.birthtime_valid)
          metadata.stat.birthtime = {sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec};
        metadata.flags_valid = true;
        if (sx.stx_mask) {
          // Report restrictions from Linux without changing them.
          if (sx.stx_attributes & STATX_ATTR_NODUMP) metadata.stat.flags |= 1;
          if (sx.stx_attributes & STATX_ATTR_IMMUTABLE) metadata.stat.flags |= 0x00020000;
          if (sx.stx_attributes & STATX_ATTR_APPEND) metadata.stat.flags |= 0x00040000;
        }
      }
      size_t bytes = cider::upstream::bsd_abi::pack_bulk_record(
          attrs, options, entry.name, path, metadata, parent.st_ino, e,
          entry.type == DT_DIR, record);
      if (!bytes) return finish(d::EOVERFLOW_, false);
      if (bytes > cap - used) return finish(d::ERANGE_, false);
      if (!e && st.st_ino) {
        if (!listed_paths_) listed_paths_ = std::make_unique<ListedPaths>();
        listed_paths_->remember(metadata.stat.dev, st.st_ino, path);
      }
      std::memcpy(out + used, record.bytes.data(), bytes);
      used += bytes;
      ++count;
      consumed = entry.next;
    }
  }
}

Result Vfs::getxattr(int at, const std::string& name, const std::string& attr,
                     void* out, size_t cap, uint64_t options) const {
  if (cap && !out) return {.err = d::EINVAL_};
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  OwnedFd node;
  if (int e = xattr_pin(path, options, node)) return {.err = e};
  errno = 0;
  const ssize_t n =
      ::getxattr(procfd(node.get()).c_str(), host_attr.c_str(), out, cap);
  if (n < 0) return {.err = xattr_missing_error(errno)};
  return {.v0 = static_cast<uint64_t>(n)};
}

Result Vfs::fgetxattr(int fd, const std::string& attr, void* out, size_t cap,
                      uint64_t options) const {
  (void)options;
  if (cap && !out) return {.err = d::EINVAL_};
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  errno = 0;
  const ssize_t n =
      ::getxattr(procfd(s->fd.get()).c_str(), host_attr.c_str(), out, cap);
  if (n < 0) return {.err = xattr_missing_error(errno)};
  return {.v0 = static_cast<uint64_t>(n)};
}

Result Vfs::setxattr(int at, const std::string& name, const std::string& attr,
                     const void* value, size_t size, uint64_t options) {
  if (size && !value) return {.err = d::EINVAL_};
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  // As on a filesystem without AppleFSCompression, refuse the compressed-file
  // marker instead of storing an attribute nothing here decompresses.
  if (attr == "com.apple.decmpfs") return {.err = d::ENOTSUP_};
  int host_flags = 0;
  if (int e = xattr_host_flags(options, host_flags)) return {.err = e};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (!writable_root_ && !tmp_suffix(path)) return {.err = d::EROFS_};
  OwnedFd node;
  if (int e = xattr_pin(path, options, node)) return {.err = e};
  errno = 0;
  if (::setxattr(procfd(node.get()).c_str(), host_attr.c_str(), value, size,
                 host_flags) != 0) {
    int saved = errno;
    if (saved == EPERM && attr.starts_with("com.apple.rootless")) {
      struct stat st{};
      if (::fstat(node.get(), &st) == 0 && S_ISLNK(st.st_mode)) return {};
    }
    const int e = xattr_set_error(saved, host_flags);
    if (e) return {.err = e};
  }
  return {};
}
Result Vfs::fsetxattr(int fd, const std::string& attr, const void* value, size_t size,
                      uint64_t options) {
  if (size && !value) return {.err = d::EINVAL_};
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  if (attr == "com.apple.decmpfs") return {.err = d::ENOTSUP_};
  int host_flags = 0;
  if (int e = xattr_host_flags(options, host_flags)) return {.err = e};
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (!s->writable_view) return {.err = d::EROFS_};
  if (s->tmp_backed) {
    if (!tmp_still_isolated()) return {.err = d::EACCES_};
    struct stat st{};
    if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
    if (!safe_tmp_inode(st)) return {.err = d::EACCES_};
  }
  errno = 0;
  if (::setxattr(procfd(s->fd.get()).c_str(), host_attr.c_str(), value, size,
                 host_flags) != 0) {
    const int e = xattr_set_error(errno, host_flags);
    if (e) return {.err = e};
  }
  return {};
}

Result Vfs::removexattr(int at, const std::string& name, const std::string& attr,
                        uint64_t options) {
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  if (!writable_root_ && !tmp_suffix(path)) return {.err = d::EROFS_};
  OwnedFd node;
  if (int e = xattr_pin(path, options, node)) return {.err = e};
  errno = 0;
  if (::removexattr(procfd(node.get()).c_str(), host_attr.c_str()) != 0) {
    const int saved = errno;
    int e = xattr_missing_error(saved);
    if ((saved == EPERM || saved == EBADF) && e != d::ENOATTR_) {
      struct stat st{};
      if (::fstat(node.get(), &st) == 0 && S_ISLNK(st.st_mode)) e = d::ENOATTR_;
    }
    return {.err = e};
  }
  return {};
}

Result Vfs::fremovexattr(int fd, const std::string& attr, uint64_t options) {
  (void)options;
  std::string host_attr;
  if (int e = xattr_host_name(attr, host_attr)) return {.err = e};
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (!s->writable_view) return {.err = d::EROFS_};
  if (s->tmp_backed) {
    if (!tmp_still_isolated()) return {.err = d::EACCES_};
    struct stat st{};
    if (::fstat(s->fd.get(), &st)) return {.err = host_error()};
    if (!safe_tmp_inode(st)) return {.err = d::EACCES_};
  }
  errno = 0;
  if (::removexattr(procfd(s->fd.get()).c_str(), host_attr.c_str()) != 0) {
    const int saved = errno;
    int e = xattr_missing_error(saved);
    if ((saved == EPERM || saved == EBADF) && e != d::ENOATTR_) {
      struct stat st{};
      if (::fstat(s->fd.get(), &st) == 0 && S_ISLNK(st.st_mode)) e = d::ENOATTR_;
    }
    return {.err = e};
  }
  return {};
}

Result Vfs::listxattr(int at, const std::string& name, std::string& names,
                      uint64_t options) const {
  names.clear();
  std::string path;
  if (int e = full_path(at, name, path)) return {.err = e};
  OwnedFd node;
  if (int e = xattr_pin(path, options, node)) return {.err = e};
  int linux_error = 0;
  if (xattr_list(procfd(node.get()), names, linux_error) != 0)
    return {.err = d::err(linux_error)};
  return {.v0 = static_cast<uint64_t>(names.size())};
}

Result Vfs::flistxattr(int fd, std::string& names, uint64_t options) const {
  (void)options;
  names.clear();
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  int linux_error = 0;
  if (xattr_list(procfd(s->fd.get()), names, linux_error) != 0)
    return {.err = d::err(linux_error)};
  return {.v0 = static_cast<uint64_t>(names.size())};
}

Result Vfs::seek(int fd, int64_t off, int whence) {
  const auto* s = lookup(fd);
  if (!s) return {.err = d::EBADF_};
  if (whence < SEEK_SET || whence > SEEK_END) return {.err = d::EINVAL_};
  return host_result(::lseek(s->fd.get(), off, whence));
}
int Vfs::winsize(int fd, void* out) const {
  const auto* s = lookup(fd);
  if (!s) return d::EBADF_;
  if (s->kind != Kind::Output) return d::ENOTTY_;
  return ::ioctl(s->fd.get(), TIOCGWINSZ, out) < 0 ? host_error() : 0;
}
}  // namespace cider::upstream::bsd
