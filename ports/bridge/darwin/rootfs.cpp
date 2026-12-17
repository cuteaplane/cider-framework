// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1B: guest rootfs path normalization and mapping.

#include "bridge/darwin/rootfs.h"

#include <cstring>

namespace cider::bridge::darwin {

namespace {

// Append/normalize path components into a fixed "/a/b" buffer.
// Returns 0, EACCES (escape above root), or ENAMETOOLONG.
int32_t parse_components(const char* path, char* cur, size_t& cur_len) noexcept {
  size_t i = 0;
  while (path[i] != '\0') {
    while (path[i] == '/') {
      ++i;
    }
    if (path[i] == '\0') {
      break;
    }
    const size_t start = i;
    while (path[i] != '\0' && path[i] != '/') {
      ++i;
    }
    const size_t n = i - start;
    if (n == 1 && path[start] == '.') {
      continue;
    }
    if (n == 2 && path[start] == '.' && path[start + 1] == '.') {
      if (cur_len == 0) {
        return kDarwinEACCES;  // attempt to escape the guest root
      }
      while (cur_len > 0 && cur[cur_len - 1] != '/') {
        --cur_len;
      }
      if (cur_len > 0) {
        --cur_len;
      }
      continue;
    }
    if (cur_len + 1 + n >= kDarwinPathMax) {
      return kDarwinENAMETOOLONG;
    }
    cur[cur_len++] = '/';
    std::memcpy(cur + cur_len, path + start, n);
    cur_len += n;
  }
  return 0;
}

}  // namespace

bool Rootfs::init(const char* host_root, const char* guest_cwd) noexcept {
  if (host_root == nullptr || host_root[0] == '\0' || host_root[0] != '/') {
    return false;
  }
  std::string root(host_root);
  while (root.size() > 1 && root.back() == '/') {
    root.pop_back();
  }
  if (root.size() >= kDarwinHostPathMax - 1) {
    return false;
  }
  char normalized_cwd[kDarwinPathMax] = {};
  const int32_t status = normalize_guest_path(
      "/", guest_cwd != nullptr ? guest_cwd : "/", normalized_cwd,
      sizeof(normalized_cwd));
  if (status != 0) {
    return false;
  }
  root_ = std::move(root);
  cwd_ = normalized_cwd;
  return true;
}

int32_t Rootfs::normalize_guest_path(const char* base_guest,
                                     const char* raw_path, char* guest_out,
                                     size_t guest_cap) noexcept {
  if (guest_out == nullptr || guest_cap < 2) {
    return kDarwinENAMETOOLONG;
  }
  if (raw_path == nullptr) {
    return kDarwinEFAULT;
  }
  const size_t raw_len = std::strlen(raw_path);
  if (raw_len == 0) {
    return kDarwinENOENT;
  }
  if (raw_len >= kDarwinPathMax) {
    return kDarwinENAMETOOLONG;
  }

  char cur[kDarwinPathMax] = {};
  size_t cur_len = 0;

  if (raw_path[0] != '/') {
    const char* base = (base_guest != nullptr && base_guest[0] != '\0')
                           ? base_guest
                           : "/";
    if (base[0] != '/') {
      return kDarwinEINVAL;
    }
    const int32_t base_status = parse_components(base, cur, cur_len);
    if (base_status != 0) {
      return base_status;
    }
  }
  const int32_t status = parse_components(raw_path, cur, cur_len);
  if (status != 0) {
    return status;
  }

  if (cur_len == 0) {
    guest_out[0] = '/';
    guest_out[1] = '\0';
    return 0;
  }
  if (cur_len + 1 > guest_cap) {
    return kDarwinENAMETOOLONG;
  }
  std::memcpy(guest_out, cur, cur_len);
  guest_out[cur_len] = '\0';
  return 0;
}

int32_t Rootfs::resolve_host_path(const char* base_guest, const char* raw_path,
                                  char* host_out, size_t host_cap,
                                  char* guest_out,
                                  size_t guest_cap) const noexcept {
  if (host_out == nullptr || host_cap == 0) {
    return kDarwinENAMETOOLONG;
  }
  char normalized[kDarwinPathMax] = {};
  const int32_t status = normalize_guest_path(
      base_guest != nullptr ? base_guest : cwd_.c_str(), raw_path, normalized,
      sizeof(normalized));
  if (status != 0) {
    return status;
  }
  if (guest_out != nullptr && guest_cap > 0) {
    const size_t glen = std::strlen(normalized);
    if (glen + 1 > guest_cap) {
      return kDarwinENAMETOOLONG;
    }
    std::memcpy(guest_out, normalized, glen + 1);
  }

  const char* root = root_.empty() ? "/" : root_.c_str();
  const size_t root_len = std::strlen(root);
  const bool root_is_slash = (root_len == 1 && root[0] == '/');
  const bool guest_is_root = (normalized[1] == '\0');

  size_t needed = 0;
  if (root_is_slash) {
    needed = std::strlen(normalized);
  } else if (guest_is_root) {
    needed = root_len;
  } else {
    needed = root_len + std::strlen(normalized);
  }
  if (needed + 1 > host_cap) {
    return kDarwinENAMETOOLONG;
  }
  if (root_is_slash) {
    std::memcpy(host_out, normalized, needed + 1);
  } else {
    std::memcpy(host_out, root, root_len);
    if (guest_is_root) {
      host_out[root_len] = '\0';
    } else {
      std::memcpy(host_out + root_len, normalized, std::strlen(normalized) + 1);
    }
  }
  return 0;
}

int32_t Rootfs::guest_path_from_host(const char* host_path, char* guest_out,
                                     size_t guest_cap) const noexcept {
  if (host_path == nullptr) {
    return kDarwinEFAULT;
  }
  if (guest_out == nullptr || guest_cap < 2) {
    return kDarwinENAMETOOLONG;
  }
  const char* root = root_.empty() ? "/" : root_.c_str();
  const size_t root_len = std::strlen(root);
  const bool root_is_slash = (root_len == 1 && root[0] == '/');

  const char* relative = nullptr;
  if (root_is_slash) {
    if (host_path[0] != '/') {
      return kDarwinEACCES;
    }
    relative = host_path;
  } else {
    if (std::strncmp(host_path, root, root_len) != 0) {
      return kDarwinEACCES;
    }
    const char* rest = host_path + root_len;
    if (*rest == '\0') {
      relative = "/";
    } else if (*rest == '/') {
      relative = rest;
    } else {
      // Same string prefix but not a path component boundary (e.g. root2).
      return kDarwinEACCES;
    }
  }
  const size_t rlen = std::strlen(relative);
  if (rlen + 1 > guest_cap) {
    return kDarwinENAMETOOLONG;
  }
  std::memcpy(guest_out, relative, rlen + 1);
  return 0;
}

}  // namespace cider::bridge::darwin
