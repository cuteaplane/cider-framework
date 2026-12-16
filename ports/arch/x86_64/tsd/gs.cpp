// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 1A: x86_64 %gs (Darwin Guest TSD) switching backend.
//
// Darwin x86_64 guests use %gs as their per-thread TSD pointer while the
// Linux host keeps its TLS in %fs. This backend never writes FS/GS selector
// state through libc and never reads/writes host TLS; ARCH_SET_GS/ARCH_GET_GS
// use raw syscall instructions so even errno/TLS stay untouched.
//
// Interface (declared here because the Phase 1A A6 file whitelist has no
// header), in namespace cider::arch::x86_64::tsd:
//
//   enum class GsBackend : uint8_t { auto_select = 0, fsgsbase = 1, arch_prctl = 2 };
//   const char* backend_name(GsBackend backend) noexcept;
//   struct GsSupport {
//     bool fsgsbase_usable;
//     bool arch_prctl_ok;
//     GsBackend preferred;
//   };
//   GsSupport probe_gs_support() noexcept;
//   bool read_gs_base(uint64_t& out, int* host_errno = nullptr,
//                     GsBackend requested = GsBackend::auto_select) noexcept;
//   bool write_gs_base(uint64_t base, int* host_errno = nullptr,
//                      GsBackend requested = GsBackend::auto_select) noexcept;
//   bool read_fs_base(uint64_t& out, int* host_errno = nullptr) noexcept;
//   struct GsBinding {
//     uint64_t saved_gs_base;
//     uint64_t guest_gs_base;
//     uint64_t saved_fs_base;
//     GsBackend backend;
//     bool active;
//   };
//   cider::api::ExecStatus bind_guest_tsd(
//       GsBinding& binding, uint64_t guest_tsd_base, cider::api::ExecError& error,
//       GsBackend requested = GsBackend::auto_select) noexcept;
//   cider::api::ExecStatus unbind_guest_tsd(
//       GsBinding& binding, cider::api::ExecError& error) noexcept;
//   cider::api::ExecStatus set_tsd(
//       cider::api::GuestContext& context, uint64_t tsd_base,
//       cider::api::ExecError& error,
//       GsBackend requested = GsBackend::auto_select) noexcept;
//
// auto_select prefers FSGSBASE instructions when the CPUID bit is present AND
// a live rdgsbase probe succeeds, otherwise it falls back to arch_prctl. Tests
// and callers may force either backend explicitly.

#include <asm/prctl.h>
#include <sys/syscall.h>

#include <cerrno>
#include <cstdint>

#include "api/exec.h"

namespace cider::arch::x86_64 {

// Provided by features.cpp.
bool fsgsbase_instruction_usable() noexcept;

}  // namespace cider::arch::x86_64

namespace cider::arch::x86_64::tsd {

enum class GsBackend : uint8_t {
  auto_select = 0,
  fsgsbase = 1,
  arch_prctl = 2,
};

struct GsSupport {
  bool fsgsbase_usable = false;
  bool arch_prctl_ok = false;
  GsBackend preferred = GsBackend::auto_select;
};

struct GsBinding {
  uint64_t saved_gs_base = 0;
  uint64_t guest_gs_base = 0;
  uint64_t saved_fs_base = 0;
  GsBackend backend = GsBackend::auto_select;
  bool active = false;
};

namespace {

enum DetailStage : uint32_t {
  kStageBackendUnavailable = 1,
  kStageReadGs = 2,
  kStageWriteGs = 3,
  kStageVerifyGs = 4,
  kStageHostFsChanged = 5,
  kStageRestoreGs = 6,
  kStageVerifyRestoredGs = 7,
  kStageInvalidContext = 8,
  kStageInvalidState = 9,
};

constexpr uint64_t make_detail(GsBackend backend, uint32_t stage) noexcept {
  return (static_cast<uint64_t>(backend) << 32) | static_cast<uint64_t>(stage);
}

int decode_syscall_errno(long ret) noexcept {
  if (ret < 0 && ret >= -4095) {
    return static_cast<int>(-ret);
  }
  return 0;
}

// Raw SYS_arch_prctl(code, arg): avoids libc syscall() so host errno in %fs TLS
// is never touched on either success or failure.
long raw_arch_prctl(uint32_t code, uint64_t arg) noexcept {
  long ret = 0;
  __asm__ __volatile__(
      "syscall"
      : "=a"(ret)
      : "a"(static_cast<long>(__NR_arch_prctl)),
        "D"(static_cast<long>(code)),
        "S"(static_cast<unsigned long>(arg))
      : "rcx", "r11", "memory");
  return ret;
}

uint64_t rdgsbase_insn() noexcept {
  uint64_t base = 0;
  __asm__ __volatile__("rdgsbase %0" : "=r"(base) :: "memory");
  return base;
}

void wrgsbase_insn(uint64_t base) noexcept {
  __asm__ __volatile__("wrgsbase %0" : : "r"(base) : "memory");
}

uint64_t rdfsbase_insn() noexcept {
  uint64_t base = 0;
  __asm__ __volatile__("rdfsbase %0" : "=r"(base) :: "memory");
  return base;
}

uint64_t address_as_u64(const uint64_t* pointer) noexcept {
  return static_cast<uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

bool resolve_backend(GsBackend requested, GsBackend& resolved) noexcept {
  if (requested == GsBackend::fsgsbase) {
    if (!fsgsbase_instruction_usable()) {
      return false;
    }
    resolved = GsBackend::fsgsbase;
    return true;
  }
  if (requested == GsBackend::arch_prctl) {
    resolved = GsBackend::arch_prctl;
    return true;
  }
  resolved = fsgsbase_instruction_usable() ? GsBackend::fsgsbase : GsBackend::arch_prctl;
  return true;
}

bool read_gs_with(GsBackend backend, uint64_t& out, int& err) noexcept {
  err = 0;
  if (backend == GsBackend::fsgsbase) {
    if (!fsgsbase_instruction_usable()) {
      err = ENOTSUP;
      return false;
    }
    out = rdgsbase_insn();
    return true;
  }

  uint64_t value = 0;
  const long ret = raw_arch_prctl(ARCH_GET_GS, address_as_u64(&value));
  if (ret != 0) {
    err = decode_syscall_errno(ret);
    if (err == 0) {
      err = EIO;
    }
    return false;
  }
  out = value;
  return true;
}

bool write_gs_with(GsBackend backend, uint64_t base, int& err) noexcept {
  err = 0;
  if (backend == GsBackend::fsgsbase) {
    if (!fsgsbase_instruction_usable()) {
      err = ENOTSUP;
      return false;
    }
    wrgsbase_insn(base);
    return true;
  }

  const long ret = raw_arch_prctl(ARCH_SET_GS, base);
  if (ret != 0) {
    err = decode_syscall_errno(ret);
    if (err == 0) {
      err = EIO;
    }
    return false;
  }
  return true;
}

bool read_fs_base_raw(uint64_t& out, int& err) noexcept {
  err = 0;
  if (fsgsbase_instruction_usable()) {
    out = rdfsbase_insn();
    return true;
  }

  uint64_t value = 0;
  const long ret = raw_arch_prctl(ARCH_GET_FS, address_as_u64(&value));
  if (ret != 0) {
    err = decode_syscall_errno(ret);
    if (err == 0) {
      err = EIO;
    }
    return false;
  }
  out = value;
  return true;
}

void clear_error(api::ExecError& error) noexcept {
  error.contract_version = api::kExecContractVersion;
  error.status = api::ExecStatus::ok;
  error.host_errno = 0;
  error.detail = 0;
  error.reserved0 = 0;
}

api::ExecStatus fail(api::ExecError& error, api::ExecStatus status, int host_errno,
                     uint64_t detail) noexcept {
  clear_error(error);
  error.status = status;
  error.host_errno = host_errno;
  error.detail = detail;
  return status;
}

}  // namespace

const char* backend_name(GsBackend backend) noexcept {
  switch (backend) {
    case GsBackend::auto_select:
      return "auto";
    case GsBackend::fsgsbase:
      return "fsgsbase";
    case GsBackend::arch_prctl:
      return "arch_prctl";
  }
  return "unknown";
}

GsSupport probe_gs_support() noexcept {
  GsSupport support{};
  support.fsgsbase_usable = fsgsbase_instruction_usable();
  uint64_t ignored = 0;
  int err = 0;
  support.arch_prctl_ok = read_gs_with(GsBackend::arch_prctl, ignored, err);
  if (support.fsgsbase_usable) {
    support.preferred = GsBackend::fsgsbase;
  } else if (support.arch_prctl_ok) {
    support.preferred = GsBackend::arch_prctl;
  } else {
    support.preferred = GsBackend::auto_select;
  }
  return support;
}

bool read_gs_base(uint64_t& out, int* host_errno, GsBackend requested) noexcept {
  GsBackend resolved = GsBackend::auto_select;
  if (!resolve_backend(requested, resolved)) {
    if (host_errno != nullptr) {
      *host_errno = ENOTSUP;
    }
    return false;
  }
  int err = 0;
  const bool ok = read_gs_with(resolved, out, err);
  if (host_errno != nullptr) {
    *host_errno = err;
  }
  return ok;
}

bool write_gs_base(uint64_t base, int* host_errno, GsBackend requested) noexcept {
  GsBackend resolved = GsBackend::auto_select;
  if (!resolve_backend(requested, resolved)) {
    if (host_errno != nullptr) {
      *host_errno = ENOTSUP;
    }
    return false;
  }
  int err = 0;
  const bool ok = write_gs_with(resolved, base, err);
  if (host_errno != nullptr) {
    *host_errno = err;
  }
  return ok;
}

bool read_fs_base(uint64_t& out, int* host_errno) noexcept {
  int err = 0;
  const bool ok = read_fs_base_raw(out, err);
  if (host_errno != nullptr) {
    *host_errno = err;
  }
  return ok;
}

api::ExecStatus bind_guest_tsd(GsBinding& binding, uint64_t guest_tsd_base,
                               api::ExecError& error, GsBackend requested) noexcept {
  clear_error(error);
  if (binding.active) {
    return fail(error, api::ExecStatus::invalid_state, 0,
                make_detail(requested, kStageInvalidState));
  }

  GsBackend backend = GsBackend::auto_select;
  if (!resolve_backend(requested, backend)) {
    return fail(error, api::ExecStatus::unsupported_arch, ENOTSUP,
                make_detail(requested, kStageBackendUnavailable));
  }

  int err = 0;
  uint64_t saved_gs = 0;
  if (!read_gs_with(backend, saved_gs, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageReadGs));
  }
  uint64_t fs_before = 0;
  if (!read_fs_base_raw(fs_before, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageReadGs));
  }

  if (!write_gs_with(backend, guest_tsd_base, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageWriteGs));
  }

  uint64_t readback = 0;
  if (!read_gs_with(backend, readback, err) || readback != guest_tsd_base) {
    int rollback_err = 0;
    const bool rolled_back = write_gs_with(backend, saved_gs, rollback_err);
    if (!rolled_back) {
      return fail(error, api::ExecStatus::restore_failed, rollback_err,
                  make_detail(backend, kStageRestoreGs));
    }
    if (err != 0) {
      return fail(error, api::ExecStatus::host_error, err,
                  make_detail(backend, kStageVerifyGs));
    }
    return fail(error, api::ExecStatus::restore_failed, 0,
                make_detail(backend, kStageVerifyGs));
  }

  uint64_t fs_after = 0;
  if (!read_fs_base_raw(fs_after, err) || fs_after != fs_before) {
    int rollback_err = 0;
    const bool rolled_back = write_gs_with(backend, saved_gs, rollback_err);
    if (!rolled_back) {
      return fail(error, api::ExecStatus::restore_failed, rollback_err,
                  make_detail(backend, kStageRestoreGs));
    }
    return fail(error, api::ExecStatus::restore_failed, err,
                make_detail(backend, kStageHostFsChanged));
  }

  binding.saved_gs_base = saved_gs;
  binding.guest_gs_base = guest_tsd_base;
  binding.saved_fs_base = fs_before;
  binding.backend = backend;
  binding.active = true;
  return api::ExecStatus::ok;
}

api::ExecStatus unbind_guest_tsd(GsBinding& binding, api::ExecError& error) noexcept {
  clear_error(error);
  if (!binding.active) {
    return fail(error, api::ExecStatus::invalid_state, 0,
                make_detail(binding.backend, kStageInvalidState));
  }

  int err = 0;
  uint64_t fs_before = 0;
  if (!read_fs_base_raw(fs_before, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(binding.backend, kStageReadGs));
  }

  if (!write_gs_with(binding.backend, binding.saved_gs_base, err)) {
    return fail(error, api::ExecStatus::restore_failed, err,
                make_detail(binding.backend, kStageRestoreGs));
  }

  uint64_t readback = 0;
  if (!read_gs_with(binding.backend, readback, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(binding.backend, kStageVerifyRestoredGs));
  }
  if (readback != binding.saved_gs_base) {
    return fail(error, api::ExecStatus::restore_failed, 0,
                make_detail(binding.backend, kStageVerifyRestoredGs));
  }

  // The GS base is restored from here on. Verify host TLS state was neither
  // modified inside the guest scope nor by our own restore path.
  binding.active = false;
  uint64_t fs_after = 0;
  if (!read_fs_base_raw(fs_after, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(binding.backend, kStageReadGs));
  }
  if (fs_before != binding.saved_fs_base || fs_after != binding.saved_fs_base) {
    return fail(error, api::ExecStatus::restore_failed, 0,
                make_detail(binding.backend, kStageHostFsChanged));
  }
  return api::ExecStatus::ok;
}

api::ExecStatus set_tsd(api::GuestContext& context, uint64_t tsd_base,
                        api::ExecError& error, GsBackend requested) noexcept {
  clear_error(error);
  if (context.contract_version != api::kExecContractVersion) {
    return fail(error, api::ExecStatus::invalid_argument, 0,
                make_detail(requested, kStageInvalidContext));
  }

  GsBackend backend = GsBackend::auto_select;
  if (!resolve_backend(requested, backend)) {
    return fail(error, api::ExecStatus::unsupported_arch, ENOTSUP,
                make_detail(requested, kStageBackendUnavailable));
  }

  int err = 0;
  uint64_t previous_gs = 0;
  if (!read_gs_with(backend, previous_gs, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageReadGs));
  }
  uint64_t fs_before = 0;
  if (!read_fs_base_raw(fs_before, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageReadGs));
  }

  if (!write_gs_with(backend, tsd_base, err)) {
    return fail(error, api::ExecStatus::host_error, err,
                make_detail(backend, kStageWriteGs));
  }

  uint64_t readback = 0;
  if (!read_gs_with(backend, readback, err) || readback != tsd_base) {
    int rollback_err = 0;
    const bool rolled_back = write_gs_with(backend, previous_gs, rollback_err);
    if (!rolled_back) {
      return fail(error, api::ExecStatus::restore_failed, rollback_err,
                  make_detail(backend, kStageRestoreGs));
    }
    if (err != 0) {
      return fail(error, api::ExecStatus::host_error, err,
                  make_detail(backend, kStageVerifyGs));
    }
    return fail(error, api::ExecStatus::restore_failed, 0,
                make_detail(backend, kStageVerifyGs));
  }

  uint64_t fs_after = 0;
  if (!read_fs_base_raw(fs_after, err) || fs_after != fs_before) {
    int rollback_err = 0;
    const bool rolled_back = write_gs_with(backend, previous_gs, rollback_err);
    if (!rolled_back) {
      return fail(error, api::ExecStatus::restore_failed, rollback_err,
                  make_detail(backend, kStageRestoreGs));
    }
    return fail(error, api::ExecStatus::restore_failed, err,
                make_detail(backend, kStageHostFsChanged));
  }

  context.tsd_base = tsd_base;
  context.state_flags = context.state_flags | api::GuestStateFlags::tsd_valid;
  return api::ExecStatus::ok;
}

}  // namespace cider::arch::x86_64::tsd
