// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstring>

#include "../../api/mig.h"
#include "gen/mig_names.inc"
#include "mig.h"

namespace cider::upstream::dispatch::mig_query {

// Called by the kernel MIG demux only after IPC has checked the send right
// and resolved the destination object. No provider handles IPC authorization,
// changes the destination, or constructs port rights, reply headers or NDR.
inline bool validate_host_query(idroid::mig::Kobj destination,
                                const idroid::mig::Request& request,
                                idroid::mig::ReplySpec& reply,
                                uint32_t expected_data_size = 0) {
  constexpr int kInvalidArgument = 4;
  constexpr int kMigBadArguments = -304;
  constexpr uint32_t kHeaderSize = 24;
  constexpr uint32_t kComplex = 0x80000000u;
  reply = {};
  if (destination != idroid::mig::Kobj::kHost &&
      destination != idroid::mig::Kobj::kHostPriv) {
    reply.ret = kInvalidArgument;
    return false;
  }
  // mach_host.defs: 201/202 are header only; 200 contains an NDR
  // record followed by two 32-bit fields (flavor and output capacity).
  const uint32_t expected_size = kHeaderSize + (expected_data_size ? 8 + expected_data_size : 0);
  if (request.size != expected_size || (request.bits & kComplex) != 0 ||
      request.nports != 0 || request.data_size != expected_data_size) {
    reply.ret = kMigBadArguments;
    return false;
  }
  if (expected_data_size) {
    // Current guest ABIs use the standard little-endian NDR record.
    constexpr uint8_t kNdr[8]{0, 0, 0, 0, 1, 0, 0, 0};
    if (!request.body || request.data != request.body + sizeof kNdr ||
        std::memcmp(request.body, kNdr, sizeof kNdr) != 0) {
      reply.ret = kMigBadArguments;
      return false;
    }
  }
  return true;
}

// false leaves the reply untouched for normal demux (including native hosts).
inline bool try_host_kernel_version(idroid::mig::Kobj destination,
                                    const idroid::mig::Request& request,
                                    idroid::mig::ReplySpec& reply) {
  if (request.id != idroid::gen::MIG_host_kernel_version) return false;
  const auto provider = api::mig::current_host_info_provider();
  if (provider.contract_version != api::mig::kHostInfoContractVersion ||
      provider.kernel_version == nullptr) return false;
  if (!validate_host_query(destination, request, reply)) return true;
  constexpr int kFailure = 5;

  // mach_types.defs: a kernel_version_t reply is a variable c_string[*:512].
  // Source text is bounded before writing into the shared MIG reply builder.
  std::array<char, api::mig::kKernelVersionCapacity> text{};
  uint32_t length = 0;
  if (!provider.kernel_version(provider.context, text.data(), text.size(), length) ||
      length == 0 || length > text.size() || text[length - 1] != '\0' ||
      std::memchr(text.data(), '\0', length - 1) != nullptr) {
    reply.ret = kFailure;
    return true;
  }
  reply.cstr(text.data(), length);
  return true;
}

// MIG 202's compatibility reply is a single LP64 vm_size_t. With no
// configured guest override, the original native handler remains responsible.
inline bool try_host_page_size(idroid::mig::Kobj destination,
                               const idroid::mig::Request& request,
                               idroid::mig::ReplySpec& reply) {
  if (request.id != idroid::gen::MIG_host_page_size) return false;
  const auto provider = api::mig::current_host_info_provider();
  if (provider.contract_version != api::mig::kHostInfoContractVersion ||
      provider.page_size == 0) return false;
  if (!validate_host_query(destination, request, reply)) return true;
  // The current Darwin LP64 guest profiles support 4 KiB and 16 KiB.
  // An unsupported profile must fail, not silently publish the host's size.
  if (provider.page_size != 4096 && provider.page_size != 16384) {
    reply.ret = 4;  // KERN_INVALID_ARGUMENT
    return true;
  }
  reply.u64(provider.page_size);
  return true;
}

// The only host_info flavor supplied by this adapter is the ordinary
// HOST_PREFERRED_USER_ARCH (12), using the loader-confirmed execution slice.
// Never intercept other host_info/statistics flavors or expose CPU features.
inline bool try_host_preferred_arch(idroid::mig::Kobj destination,
                                    const idroid::mig::Request& request,
                                    idroid::mig::ReplySpec& reply) {
  if (request.id != idroid::gen::MIG_host_info || !request.data ||
      request.data_size < sizeof(uint32_t)) return false;
  uint32_t flavor = 0;
  std::memcpy(&flavor, request.data, sizeof flavor);
  if (flavor != 12) return false;
  const auto provider = api::mig::current_host_info_provider();
  if (provider.contract_version != api::mig::kHostInfoContractVersion ||
      !provider.handles_preferred_arch) return false;
  if (!validate_host_query(destination, request, reply, 8)) return true;

  uint32_t count = 0;
  std::memcpy(&count, request.data + 4, sizeof count);
  if (count < 2) {
    reply.ret = 5;  // KERN_FAILURE: HOST_PREFERRED_USER_ARCH_COUNT is two.
    return true;
  }
  if (provider.preferred_cpu_type == 0) {
    reply.ret = 46;  // KERN_NOT_SUPPORTED: loader has not confirmed a slice.
    return true;
  }
  reply.u32(2);  // Exactly two integer_t fields, independent of caller capacity.
  reply.u32(provider.preferred_cpu_type);
  reply.u32(provider.preferred_cpu_subtype);
  return true;
}

}  // namespace cider::upstream::dispatch::mig_query
