// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "vfs_types.h"
#include "file_abi.h"
#include "descriptor_table.h"
#include "darwin_codesign.h"
#include <memory>
#include <string>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <sys/stat.h>

namespace cider::upstream::bsd {
class OwnedFd {
 public:
  explicit OwnedFd(int fd = -1) : fd_(fd) {}
  ~OwnedFd();
  OwnedFd(const OwnedFd&) = delete;
  OwnedFd& operator=(const OwnedFd&) = delete;
  int get() const { return fd_; }
  void reset(int fd = -1);
  int release() { int n = fd_; fd_ = -1; return n; }
 private:
  int fd_;
};

// Shared Darwin attrlist ABI, independent of the execution backend.
using AttrList = cider::upstream::bsd_abi::AttrList;

// Only Service uses this table. Host fd numbers never cross the guest ABI.
class Vfs {
 public:
  Vfs();
  ~Vfs();
  bool init(int root, std::string& error);
  bool enable_writable_tmp(int private_dir, std::string& error);
  // Explicitly permit writes inside root_. The caller must pass a private
  // writable view (for ARM64e desktop: a bwrap overlay), never the read-only
  // source root. Without this call the VFS remains read-only except /tmp.
  bool enable_writable_root(std::string& error);
  // WSM-style launchd PID 1 profile: hide the registry cache and expose a
  // private VFS view of the core LaunchDaemons only. Host root is untouched.
  bool enable_launchd_profile(std::string& error);
  bool enable_sandbox_profile(std::string& error);
  // Optional ARM64 guest-root volume attribute encoder (packing-only).
  using VolumeAttrPack = int (*)(const AttrList&, uint64_t, uint8_t*, size_t, size_t*);
  void set_volume_attr_pack(VolumeAttrPack pack) { volume_attr_pack_ = pack; }
  Result open(int at, const std::string& name, uint32_t flags, uint32_t permissions = 0);
  using Guard = bsd_abi::FdGuard;
  Result open_guarded(const std::string& name, uint32_t flags, uint32_t permissions, Guard guard);
  Result change_guard(int fd, const uint64_t* old_id, uint32_t old_attrs,
                      const uint64_t* new_id, uint32_t new_attrs, int fdflags);
  int fileport_fd(int fd, int& host_fd) const;
  Result mkdir(int at, const std::string& name, uint32_t mode);
  Result unlink(int at, const std::string& name, bool directory, bool no_symlinks = false);
  Result rename(int from_at, const std::string& from, int to_at, const std::string& to);
  Result renameatx(int from_at, const std::string& from, int to_at, const std::string& to,
                   uint32_t flags);
  Result symlink(int at, const std::string& target, const std::string& name);
  Result link(int from_at, const std::string& from, int to_at, const std::string& to);
  Result chmod(int at, const std::string& name, uint32_t mode, bool follow);
  Result fchmod(int fd, uint32_t mode);
  Result chflags(int at, const std::string& name, uint32_t flags, uint32_t uid,
                 uint64_t options = 0);
  Result fchflags(int fd, uint32_t flags, uint32_t uid);
  Result chown(int at, const std::string& name, bool follow);
  Result fchown(int fd);
  Result utimes(int at, const std::string& name, bool follow);
  Result futimes(int fd);
  // Darwin statfs64 payload (2168 bytes), used by launchd and filesystem probes.
  Result statfs(int at, const std::string& name, uint8_t* out, size_t size) const;
  Result fstatfs(int fd, uint8_t* out, size_t size) const;
  Result getfsstat(uint8_t* out, size_t size) const;
  Result pathconf(int at, const std::string& name, int name_id) const;
  // Adopt a host descriptor as a guest-visible kernel queue. The VFS owns
  // and closes it like any other descriptor; the caller keeps vendor state
  // keyed by the returned host fd.
  Result install_kqueue(int host_fd, Guard guard = {});
  // The kernel removes watches while the old host fd is still valid, and
  // tracks new aliases even when they were created by spawn file actions.
  void set_fd_hooks(int (*closing)(int), void (*duplicated)(int, int)) {
    closing_ = closing;
    duplicated_ = duplicated;
  }
  void forget_reset_kqueues();
  // Resolve a guest AF_UNIX filesystem path to a host path for bind/connect,
  // creating missing parent directories in the writable overlay only.
  int socket_host_path(const std::string& name, std::string& out) const;
  // Adopt a host regular-file descriptor with the supplied guest open flags.
  // The VFS owns the host descriptor from this point; access mode and CLOEXEC
  // are recorded in the guest descriptor state.
  Result install_file(int host_fd, uint32_t flags);
  // Semaphore handles occupy guest slots, but only the semaphore syscalls
  // may access their backing. Ordinary I/O, fileports and mmap must not.
  Result install_semaphore(int host_fd);
  int semaphore_fd(int fd) const;
  // POSIX shared memory is data, not executable host file material.
  mode_t shm_create_mode(uint32_t mode) const { return mode & 0666 & ~umask_; }
  // Adopt a host AF_UNIX socket descriptor. Tracks socket identity for
  // ENOTSOCK checks and bound-address metadata shared by dup aliases.
  Result install_socket(int host_fd, uint32_t flags);
  bool has_fd(int fd) const;
  bool is_socket(int fd) const;
  bool is_pipe(int fd) const;
  bool is_fsevents_device(int fd) const;
  bool is_fsevents_watcher(int fd) const;
  Result fsevents_clone(int device_fd);
  bool socket_address(int fd, std::vector<uint8_t>& out) const;
  void set_socket_address(int fd, const std::vector<uint8_t>& raw,
                          const std::string& host = {});
  bool bound_socket_for_host(const std::string& host,
                             std::vector<uint8_t>& out) const;
  int guest_path_from_host(const std::string& host, std::string& guest) const;
  bool is_kqueue(int fd) const;
  int host_fd_of_guest(int fd) const;
  uint64_t file_identity(int fd) const {
    const auto* s = lookup(fd);
    return s ? s->file_id : 0;
  }
  int guest_fd_of_host(int host_fd) const;
  Result truncate(const std::string& path, uint64_t size);
  Result ftruncate(int fd, uint64_t size);
  Result fsync(int fd);
  Result fdatasync(int fd);
  Result umask(uint32_t mask);
  Result close(int fd, const uint64_t* guard_id = nullptr);
  void close_on_fork() { slots_.close_on_fork(); }
  void close_on_exec();
  Result duplicate(int fd, int target, bool exact);
  Result control(int fd, int op, uint64_t arg);
  int attach_file_signature(int fd, uint64_t slice_offset, uint64_t blob_offset,
                            uint64_t blob_size, codesign::AttachedSignature& out);
  // Record the signed identity of this guest process's main executable for
  // kernel-style library-validation checks (F_CHECK_LV).
  void set_main_executable(const std::string& path);
  codesign::ConstraintResult match_main_constraint(std::span<const uint8_t> requirement) const {
    return main_signature_valid_ ? codesign::match_constraint(main_signature_, requirement)
                                 : codesign::ConstraintResult::Invalid;
  }
  const std::string& main_executable() const { return main_executable_; }
  // Boot-time host input, not a descriptor in the guest fd table. Only the
  // verified CodeDirectory identity is inherited across guest fork/exec.
  bool register_gpu_driver(int host_fd);
  int check_library_validation(int fd, int64_t slice_offset, std::string& message) const;
  int getpath(int fd, std::string& path) const;
  // Reverse lookup limited to descriptors currently open in this VFS (plus
  // the root and current directory). Returns 0 and a guest path on a match,
  // or ENOENT when the inode is not currently reachable through the VFS.
  int inode_path(uint32_t dev, uint64_t ino, std::string& path) const;
  int getcwd(std::string& path) const;
  int chdir(int at, const std::string& name);
  int fchdir(int fd);
  int stat(int at, const std::string& name, bool follow, struct stat& out) const;
  int statat(int at, const std::string& name, uint32_t flags, struct stat& out,
             uint32_t* file_flags = nullptr) const;
  int fstat(int fd, struct stat& out, uint32_t* file_flags = nullptr) const;
  static constexpr uint32_t kAccessFlags = idroid::darwin::AT_ATTR_FLAGS_ | idroid::darwin::AT_EACCESS_;
  int access(int at, const std::string& name, int mode, uint32_t flags) const;
  Result readlink(int at, const std::string& name, char* buf, size_t n) const;
  int check_io(int fd, bool writing, const uint64_t* guard_id = nullptr) const;
  // Returns an owned read-only CLOEXEC handle pinned to the readable file.
  // The caller must close it, including after an unsuccessful mapping.
  int backing_fd(int guest_fd, int* host_fd_out, uint64_t* file_size_out) const;
  Result read(int fd, void* buf, size_t n, const int64_t* offset,
              bool try_pipe = false);
  Result write(int fd, const void* buf, size_t n, const int64_t* offset = nullptr,
               const uint64_t* guard_id = nullptr);
  Result direntries(int fd, uint8_t* out, size_t n, int64_t* base);
  Result getattrlistbulk(int fd, const AttrList& attrs, uint64_t options,
                         uint8_t* out, size_t cap, size_t* written) const;
  // Non-bulk getattrlist. Serializes the Darwin record into out (bounded by
  // cap) and reports the bytes written in *written. Unsupported attribute
  // groups/bits return EINVAL; volume attributes are not implemented. A
  // buffer smaller than the full record is truncated as XNU does.
  Result getattrlist(int at, const std::string& name, const AttrList& attrs,
                     uint64_t options, uint8_t* out, size_t cap,
                     size_t* written) const;
  Result fgetattrlist(int fd, const AttrList& attrs, uint64_t options,
                      uint8_t* out, size_t cap, size_t* written) const;
  // Darwin extended attributes, exposed from the host's user.* namespace.
  // Mutating calls require an explicitly writable view (tmp or writable root);
  // reads remain available on the read-only root. Missing attributes are ENOATTR.
  Result getxattr(int at, const std::string& name, const std::string& attr,
                  void* out, size_t cap, uint64_t options) const;
  Result fgetxattr(int fd, const std::string& attr, void* out, size_t cap,
                   uint64_t options) const;
  Result setxattr(int at, const std::string& name, const std::string& attr,
                  const void* value, size_t size, uint64_t options);
  Result fsetxattr(int fd, const std::string& attr, const void* value, size_t size,
                   uint64_t options);
  Result removexattr(int at, const std::string& name, const std::string& attr,
                     uint64_t options);
  Result fremovexattr(int fd, const std::string& attr, uint64_t options);
  Result listxattr(int at, const std::string& name, std::string& names,
                   uint64_t options) const;
  Result flistxattr(int fd, std::string& names, uint64_t options) const;
  // Create an anonymous host pipe and install both ends. v0 is the read end,
  // v1 the write end. Darwin pipe2 flags are validated; O_CLOEXEC is tracked
  // per guest descriptor and is not set unless requested.
  Result pipe(uint32_t flags = 0);
  Result seek(int fd, int64_t offset, int whence);
  int winsize(int fd, void* out) const;

 private:
  enum class Kind {
    File, Input, Output, Null, Random, Urandom, Kqueue, Pipe,
    Fsevents, FseventsWatcher, Semaphore
  };
  struct Slot : cider::upstream::bsd_abi::DescriptorState {
    OwnedFd fd{};
    // Keep a silent FSEvents pipe alive until its last alias closes.
    std::shared_ptr<OwnedFd> watcher_writer;
    Kind kind = Kind::File;
    bool writable_view = false;
    bool tmp_backed = false;
    bool socket = false;
    uint64_t file_id = 0;  // open-file description identity shared by aliases
    std::vector<uint8_t> socket_addr;  // guest sockaddr bytes from bind
    std::string socket_bound_host;  // host bind path for peer lookup
    bool occupied() const { return fd.get() >= 0; }
    void clear() {
      watcher_writer.reset();
      fd.reset(); kind = Kind::File; writable_view = false; tmp_backed = false;
      flags = 0; setfd(0); guard = {}; socket = false; file_id = 0;
      socket_addr.clear(); socket_bound_host.clear();
    }
  };
  cider::upstream::bsd_abi::DescriptorTable<Slot, 512> slots_;
  int (*closing_)(int) = nullptr;
  void (*duplicated_)(int, int) = nullptr;
  int root_ = -1;  // borrowed, never closed
  VolumeAttrPack volume_attr_pack_ = nullptr;
  OwnedFd cwd_;
  OwnedFd tmp_;  // owned duplicate of explicitly supplied, isolated scratch directory
  mutable OwnedFd long_socket_dir_;  // pinned internal dir for too-long host paths
   uint64_t next_file_id_ = 1;
   bool writable_root_ = false;
  std::string launchd_view_root_;
  std::string sandbox_view_root_;
  std::string main_executable_;
  codesign::AttachedSignature main_signature_{};
  bool main_signature_valid_ = false;
  uint8_t driver_hash_type_ = 0;
  uint8_t driver_cdhash_[sizeof(codesign::AttachedSignature::cdhash)]{};
  int launchd_view(const std::string& path, std::string& host) const;
  uint32_t umask_ = 022;
  const char* tmp_suffix(const std::string& path) const;
  bool tmp_still_isolated() const;
  int tmp_parent(const std::string& path, OwnedFd& parent, std::string& name) const;
  int root_parent(const std::string& path, OwnedFd& parent, std::string& name,
                  bool no_symlinks = false) const;
  Result open_tmp(const std::string& path, uint32_t flags, uint32_t mode, int slot);
  Result open_root_writable(int base, const std::string& path, uint32_t flags,
                            uint32_t mode, int slot);
  uint64_t new_file_id() { return next_file_id_++; }
  void claim_slot(int slot, int host_fd, Kind kind, uint32_t flags, bool is_socket,
                  bool writable, bool tmp);
  int long_socket_host_path(const std::string& name, std::string& out) const;
  const Slot* lookup(int fd) const;
  int free_slot(int start) const;
  int relative_path(int hostfd, std::string& path) const;
  int full_path(int at, const std::string& name, std::string& path) const;
  int pin(const std::string& path, int flags, bool no_symlinks, OwnedFd& out,
          bool unique = false) const;
  int pin_nofollow_any(const std::string& path, OwnedFd& out) const;
  int xattr_pin(const std::string& path, uint64_t options, OwnedFd& out) const;
  Result pack_getattrlist(const std::string& guest_path, int node_fd,
                          const AttrList& attrs, uint64_t options, uint8_t* out,
                          size_t cap, size_t* written) const;
  static Kind kind(const std::string& path);
  static const char* device(Kind k);
};
}  // namespace cider::upstream::bsd
