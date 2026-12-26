// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/contract/adapter.h"

#include <new>
#include <optional>

namespace cider::unrosetta2::contract {

// Initial load and exec replacement both consume the fixed v1 ImagePlan
// when it can represent the parsed image. The existing parser also permits
// images larger than v1's segment array. Only that capacity result preserves
// the previous checked Guest::install path; all other validation failures
// propagate. Neither path authorizes the source material or maps it directly
// into host guest-VA slots. Inputs must be parser-validated owned snapshots.
inline api::ImageStatus prepare_compatible_image(
    const Image& image, Role role, const api::ImageStack& stack,
    std::optional<api::ImagePlan>& out, std::vector<Segment>& segments) {
  api::ImagePlan descriptor{};
  std::vector<Segment> prepared;
  const auto status = prepare_image(image, role, stack, descriptor, prepared);
  if (status == api::ImageStatus::ok) {
    out = descriptor;
  } else if (status == api::ImageStatus::too_many_segments) {
    try {
      prepared = image.segments;
    } catch (const std::bad_alloc&) {
      return api::ImageStatus::host_error;
    }
    out.reset(); // never publish a truncated/fabricated v1 plan
  } else {
    return status;
  }
  segments = std::move(prepared);
  return api::ImageStatus::ok;
}

}  // namespace cider::unrosetta2::contract
