// SPDX-License-Identifier: GPL-3.0-or-later
#include "runner/arm64e.h"

#include "path.h"
#include "session/path_safety.h"
#include "session/session.h"
#include "unrosetta2/runtime.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/openat2.h>
#include <openssl/sha.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace cider::runner {
namespace {

struct Fd {
  int value = -1;
  ~Fd() { if (value >= 0) ::close(value); }
  Fd() = default;
  Fd(const Fd&) = delete;
};

bool within(const std::string& base, const std::string& path) {
  return base == "/" || cider::session::path_within(base, path);
}

int failure(const std::string& reason, int code = kExitExecutionError) {
  std::fprintf(stderr, "cider: ARM64e: %s\n", reason.c_str());
  return code;
}

// Read only the version plist actually named inside the pinned guest root.
// Compare its bytes to fwprep's verified record instead of duplicating the
// property-list parser or trusting a possibly stale build string.
bool check_version_file(int root_fd, const SessionMaterial& material, std::string& error) {
  open_how how{};
  how.flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY;
  how.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
  Fd file;
  file.value = static_cast<int>(::syscall(SYS_openat2, root_fd,
      "System/Library/CoreServices/SystemVersion.plist", &how, sizeof(how)));
  struct stat st{};
  if (file.value < 0 || ::fstat(file.value, &st) || !S_ISREG(st.st_mode) ||
      st.st_size <= 0 || st.st_size > (1 << 20)) {
    error = "session material version plist missing or invalid";
    return false;
  }
  std::vector<unsigned char> bytes(static_cast<size_t>(st.st_size));
  for (size_t done = 0; done < bytes.size();) {
    const ssize_t n = ::pread(file.value, bytes.data() + done, bytes.size() - done, done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      error = "session material version plist read failed";
      return false;
    }
    done += static_cast<size_t>(n);
  }
  unsigned char extra = 0;
  if (::pread(file.value, &extra, 1, bytes.size()) != 0) {
    error = "session material version plist changed during read";
    return false;
  }
  std::array<unsigned char, SHA256_DIGEST_LENGTH> sum{};
  if (!SHA256(bytes.data(), bytes.size(), sum.data())) {
    error = "cannot hash session material version plist";
    return false;
  }
  std::string hex;
  hex.reserve(sum.size() * 2);
  constexpr char digits[] = "0123456789abcdef";
  for (unsigned char v : sum) {
    hex.push_back(digits[v >> 4]);
    hex.push_back(digits[v & 0xf]);
  }
  if (material.version_sha256 != hex) {
    error = "session material version plist digest mismatch; re-prepare a fresh session";
    return false;
  }
  return true;
}

// Existing private session lock and root layout. Unlike Intel boot, do not
// write Intel identity or IORegistry artifacts into an ARM64e session.
bool prepare_session(const CliOptions& options, Fd& root, session::SessionLock& lock,
                     std::optional<SessionMaterial>& material, std::string& error) {
  const std::string& dir = options.session_dir;
  if (dir.size() + sizeof("/root") > idroid::path::kMax) {
    error = "prepared session root path exceeds the shared path namespace limit";
    return false;
  }
  if (!session::check_session_dir(dir, error)) return false;
  if (options.has_root &&
      (within(options.root_path, dir) || within(dir, options.root_path))) {
    error = "source root and writable session directory must be separate";
    return false;
  }
  Fd base;
  base.value = ::open(dir.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (base.value < 0) { error = std::strerror(errno); return false; }
  root.value = ::openat(base.value, "root", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st{};
  if (root.value < 0 || ::fstat(root.value, &st) || st.st_uid != ::geteuid() ||
      (st.st_mode & 0022)) {
    error = "session root must be a real directory owned by the current user";
    return false;
  }

  // Do not write through aliases supplied as lock files. The parent session
  // directory is private, and the lock API additionally uses O_NOFOLLOW.
  if (::fstatat(base.value, ".session.lock", &st, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 0077)) {
      error = "invalid session lock file";
      return false;
    }
  } else if (errno != ENOENT) {
    error = std::strerror(errno);
    return false;
  }
  if (::fstatat(base.value, ".ikernel-shm", &st, AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0077)) {
      error = "invalid session shared-memory directory";
      return false;
    }
  } else if (errno != ENOENT) {
    error = std::strerror(errno);
    return false;
  }
  if (session::acquire_session_lock(dir, lock, error) != session::Status::ok) return false;
  if (!read_session_material(dir, options.arch, material, error)) return false;
  // The established desktop marker belongs to Intel preparation. A
  // translated CLI session must not silently consume that configuration.
  if (::fstatat(root.value, ".cider-prepared", &st, AT_SYMLINK_NOFOLLOW) == 0) {
    error = "Intel desktop prepared marker is not compatible with ARM64e; use a fresh session";
    return false;
  }
  if (errno != ENOENT) { error = std::strerror(errno); return false; }
  if (material && !check_version_file(root.value, *material, error)) return false;
  idroid::path::set_shm_parent(dir.c_str());
  // Keep the shared path namespace confined to the private session. The
  // translated loader and VFS still consume the pinned root fd directly.
  const std::string private_root = dir + "/root";
  idroid::path::set_root(private_root.c_str());
  return true;
}
}  // namespace

int boot_arm64e(const CliOptions& options) {
  if (options.load_only)
    return failure("load-only preflight is not implemented for ARM64e", kExitUsage);
  if (!options.dyld_mode &&
      (options.has_panel_socket || options.has_audio_socket ||
       options.has_battery_socket || options.has_gpu_socket || options.has_refresh_hz ||
       options.has_panel_size || options.has_log || options.boot_mode != BootMode::kCli))
    return failure("device and desktop options require --dyld", kExitUsage);

  Fd root;
  session::SessionLock lock;
  std::optional<SessionMaterial> material;
  if (options.dyld_mode) {
    if (options.guest_path.empty() || options.guest_path.front() != '/')
      return failure("dynamic guest program must be absolute", kExitUsage);
    if (options.has_session_dir) {
      std::string error;
      if (!prepare_session(options, root, lock, material, error))
        return failure(error);
    } else if (options.has_root) {
      root.value = ::open(options.root_path.c_str(),
                          O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (root.value < 0) return failure(std::strerror(errno), kExitImageError);
      // Do not set the upstream writable path namespace to the source root.
      // Current translated services use the confined VFS and private arena.
    } else {
      return failure("--dyld requires --root or --session-dir", kExitUsage);
    }
  } else {
    // Use the same validated, locked, private session root as dynamic mode.
    // Static images are guest paths inside that root, not arbitrary host paths.
    if (options.has_root || !options.has_session_dir ||
        options.macho_path.empty() || options.macho_path.front() != '/')
      return failure("static ARM64e execution requires --session-dir and an absolute session-root path",
                     kExitUsage);
    std::string error;
    if (!prepare_session(options, root, lock, material, error))
      return failure(error);
    if (material)
      return failure("static ARM64e execution requires a session without firmware material",
                     kExitUsage);
  }

  std::vector<std::string> strings{options.dyld_mode ? options.guest_path : options.macho_path};
  strings.insert(strings.end(), options.guest_args.begin(), options.guest_args.end());
  std::vector<char*> argv;
  argv.reserve(strings.size());
  for (auto& arg : strings) argv.push_back(arg.data());
  return unrosetta2::run(root.value, argv,
                           material ? &*material : nullptr, &options);
}
}  // namespace cider::runner
