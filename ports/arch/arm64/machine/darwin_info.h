// SPDX-License-Identifier: GPL-3.0-or-later

// Deterministic Darwin sysctl/code-signing metadata for the synthetic ARM64 guest.
// Every function works on host buffers only and returns 0 or a positive Darwin errno.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include "api/cpu.h"

namespace cider::unrosetta2::darwin_info {

// Loader-confirmed process ABI for ordinary CPU/page/timebase queries.
int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, const void* newp,
                 size_t newlen, api::ArchSlice slice = api::ArchSlice::unknown);
// sysctl.name2oid ({CTL_UNSPEC, 3}): translate a dotted name into the MIB
// accepted by sysctl(). Returns 0, ENOENT, or another Darwin errno.
int name_to_oid(const char* name, int* oid, unsigned* namelen);

// Maximum data copyout for a read-only CTL_KERN.KERN_PROC MIB, or zero
// for an unrelated/unknown MIB. Size probes may also include growth room.
inline constexpr size_t kKinfoProcSize = 648;
size_t kern_proc_reply_limit(const int* mib, unsigned namelen);

int sysctl(const int* mib, unsigned namelen, void* oldp, size_t* oldlenp,
           const void* newp, size_t newlen, api::ArchSlice slice = api::ArchSlice::unknown);

int csops_status(uint32_t ops, void* oldp, size_t oldlen, size_t* written = nullptr);
int amfi_check_dyld_policy(uint64_t input_flags, uint64_t* output_flags);

// Pure answer for the Sandbox policy's rootless trust query used by
// libsystem_sandbox's gpu_bundle_is_path_trusted() when IOGPU loads a GPU bundle.
// The guest calls __mac_syscall("Sandbox", 2, arg) where arg points at eight
// 64-bit words: +0x00 result pointer (uint64_t*), +0x08 reserved, +0x10
// operation C string, +0x18 subject selector (1 = path), +0x20 path C string,
// +0x30 reserved, +0x38 storage-class C string. This helper is called only for
// the selector-1 path form (selector 0xf0 is an fd form); it writes 1 to
// *out_result when the query is the exact "file-write-data" /
// "KernelExtensionManagement" trust check on a path inside our staged
// reims-graphics bundle, 0 otherwise, and returns 0.
 int sandbox_check_trust(uint64_t* out_result, std::string_view op, std::string_view path,
                         std::string_view storage_class);
// fd-form (selector 0xf0) rootless trust query used by rootless_check_trusted_fd
// when a file is synthetic or not covered by the sealed-root fast path.
bool sandbox_rootless_trusted_fd_path(std::string_view op, std::string_view path);

}  // namespace cider::unrosetta2::darwin_info
