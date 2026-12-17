// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 Linux session manager.
//
// One `cider` run gets one private session directory (0700, random name) below
// $XDG_RUNTIME_DIR/cider. The session holds an independent writable copy of the
// guest root (reflink when the filesystem supports FICLONE, plain copies
// otherwise - never hard links, so a daemon that truncates a file cannot touch
// the source image), plus shared memory, locks, logs and Unix device sockets.
// Large files may live in a separate on-disk work directory.
//
// The launcher also owns process supervision: it starts the Linux clients and
// then `cider`, keeps each process's stdout/stderr in the session log
// directory, forwards the exit value, and reclaims the session when it is done.
// It never prints the official three-line welcome banner: only `cider` does.

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace cider::session {

enum class Status {
  ok = 0,
  invalid,     // a caller-supplied value is malformed
  unsafe,      // path/permission/ownership check failed
  not_found,   // the session directory does not exist
  not_owner,   // the session belongs to another user
  busy,        // another live launcher already holds this session's exclusive lock
  io_error,    // a system call failed
};

const char* status_name(Status status) noexcept;

// The session directory layout. All paths are absolute.
struct Layout {
  std::string dir;      // <base>/cider-<random>, 0700
  std::string root;     // dir/root: the writable guest root copy
  std::string shm;      // dir/.ikernel-shm: idroid::path::set_shm_parent(dir)
  std::string logs;     // dir/logs
  std::string sockets;  // dir/sockets: --panel-socket/--audio-socket live here
  std::string disk;     // separate on-disk work directory (may be empty)
};

struct CreateOptions {
  std::string base_dir;    // empty: default_base_dir()
  std::string source_root; // read-only guest root to copy; empty: empty root
  std::string disk_base;   // empty: default_disk_base(); empty result: no disk dir
  std::string label;       // free-form tag recorded in the session
};

struct Session {
  std::string id;  // "cider-<random>"
  Layout layout;
  uid_t owner = 0;
  pid_t owner_pid = 0;
};

// An advisory exclusive (flock) lock on a session directory, held for as long as
// the owning process keeps the SessionLock alive. It is taken before any shared
// memory is cleared, so a second launcher cannot take over an active session and
// wipe the first launcher's shared memory. The kernel releases the lock when the
// fd is closed - i.e. when the owning process (and thus its supervised guest
// process tree) exits - even on SIGKILL, because flock tracks the open file
// description rather than a cooperative unlock.
class SessionLock {
 public:
  SessionLock() noexcept = default;
  SessionLock(const SessionLock&) = delete;
  SessionLock& operator=(const SessionLock&) = delete;
  SessionLock(SessionLock&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
  SessionLock& operator=(SessionLock&& other) noexcept {
    if (this != &other) {
      release();
      fd_ = other.fd_;
      other.fd_ = -1;
    }
    return *this;
  }
  ~SessionLock() { release(); }

  bool held() const noexcept { return fd_ >= 0; }
  int fd() const noexcept { return fd_; }
  void release() noexcept;

 private:
  friend Status acquire_session_lock(const std::string&, SessionLock&, std::string&);
  int fd_ = -1;
};

// Acquires the exclusive advisory lock `<session_dir>/.session.lock`. Returns
// Status::busy when another live launcher already holds it (the caller must NOT
// clear shared memory), Status::not_found/unsafe when the directory is unusable.
// The lock is held until the returned SessionLock is destroyed or the owning
// process exits.
Status acquire_session_lock(const std::string& session_dir, SessionLock& out,
                            std::string& error);
Status acquire_session_lock(const Session& session, SessionLock& out,
                            std::string& error);

// $XDG_RUNTIME_DIR/cider, else /run/user/<uid>/cider, else /tmp/cider-<uid>.
std::string default_base_dir();
// $XDG_STATE_HOME/cider/disk, else $HOME/.local/state/cider/disk, else empty.
std::string default_disk_base();

// Creates a new private session. The base directory is created 0700 if needed
// and checked for ownership; the session directory name is random and created
// with mkdir(0700); the source root (if any) is cloned with FICLONE or copies.
Status create_session(const CreateOptions& options, Session& out, std::string& error);

// Validates and describes an existing session directory (ownership, 0700, no
// symbolic link component, required subdirectories).
Status open_session(const std::string& dir, Session& out, std::string& error);

// Removes a session this user owns: the guest root copy, logs, sockets, shared
// memory and the disk work directory. Never follows symbolic links.
Status destroy_session(const Session& session, std::string& error);

// Removes sessions below `base_dir` that this user owns and whose owning
// process is gone. Sessions with a live owner are left alone. `removed` reports
// how many sessions were reclaimed.
Status cleanup_owned_sessions(const std::string& base_dir, std::size_t& removed,
                              std::string& error);

// Copy statistics, exposed for tests and diagnostics.
struct CloneStats {
  std::size_t dirs = 0;
  std::size_t files = 0;
  std::size_t reflinked = 0;
  std::size_t copied = 0;
  std::size_t symlinks = 0;
  std::size_t skipped = 0;
};

// Independent copy of `src` at `dst`: reflink (FICLONE) when supported, plain
// byte copy otherwise, symbolic links recreated as links. No hard links are
// created and the source is opened read-only.
Status clone_tree(const std::string& src, const std::string& dst, CloneStats& stats,
                  std::string& error);

// Writes `rel` (relative to the session directory) using the O_NOFOLLOW walk
// from path_safety.h. Absolute paths, ".." components and symbolic links are
// rejected, so nothing can be written outside the session.
Status write_session_file(const Session& session, const std::string& rel,
                          const std::string& data, mode_t mode, std::string& error);

// Device links for this session: TCP is always off (port 0); Unix sockets, when
// requested, must validate inside the session directory.
struct DeviceLinks {
  int tcp_port = 0;
  std::string panel_socket;
  std::string audio_socket;
};

Status resolve_device_links(const Session& session, const std::string* panel_socket,
                            const std::string* audio_socket, DeviceLinks& out,
                            std::string& error);

struct LaunchOptions {
  std::vector<std::string> argv;
  std::vector<std::pair<std::string, std::string>> env;
  std::string stdout_name = "child.out";
  std::string stderr_name = "child.err";
  int timeout_ms = 0;  // 0: no timeout; on timeout the child is killed, code 124
};

struct LaunchResult {
  pid_t pid = -1;
  int exit_code = 0;
  bool signaled = false;
  int signal = 0;
  bool timed_out = false;
};

// Starts one child with its own process group, stdout/stderr redirected into the
// session log directory and CIDER_SESSION_* variables set. Returns the child's
// exit value (128 + signal when it died from a signal, 124 on timeout).
Status run_session_child(const Session& session, const LaunchOptions& options,
                         LaunchResult& out, std::string& error);

// True when something accepts TCP connections on 127.0.0.1:<port>.
bool tcp_port_open(int port, int timeout_ms = 100);

// Number of official welcome banners in `text` ("Welcome to Cider Framework").
std::size_t count_banner_occurrences(const std::string& text);

}  // namespace cider::session
