// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <memory>
#include <type_traits>
#include <utility>

namespace cider::api {

// Deferred ownership handoff for a fully prepared, independently owned
// image. Callers serialize stage/commit/cancel while their guest is stopped;
// the original image must stay alive until commit or cancel. No host process
// execution, guest startup, VM mutation, descriptor close, or scheduler work
// is performed by this transaction. Such side effects remain owner policy.
template<class Image, class EntryTag>
class StagedImage {
  static_assert(std::is_trivially_copyable_v<EntryTag> &&
                std::is_nothrow_default_constructible_v<EntryTag> &&
                std::is_nothrow_copy_assignable_v<EntryTag>);

 public:
  StagedImage() = default;
  StagedImage(const StagedImage&) = delete;
  StagedImage& operator=(const StagedImage&) = delete;

  // Candidate must already be complete and unbound to a live CPU. If publish
  // fails, its caller retains ownership and the pending transaction is intact.
  bool publish(const Image& active, std::unique_ptr<Image>& candidate,
               EntryTag entry) noexcept {
    if (pending() || !candidate || candidate.get() == &active) return false;
    source_ = &active;
    entry_ = entry;
    next_ = std::move(candidate);
    return true;
  }

  [[nodiscard]] bool pending() const noexcept { return bool(next_); }
  [[nodiscard]] bool matches(const Image& active) const noexcept {
    return pending() && source_ == &active;
  }
  // Borrowed candidate/tag views for stopped owner preflight (e.g. building
  // a backend for the new image without executing it). Do not retain either
  // view beyond commit/cancel. Release candidate-dependent resources before
  // cancel; the transaction owns only the image, not those resources.
  [[nodiscard]] const Image* candidate() const noexcept { return next_.get(); }
  [[nodiscard]] Image* candidate() noexcept { return next_.get(); }
  [[nodiscard]] const EntryTag* candidate_tag() const noexcept {
    return pending() ? &entry_ : nullptr;
  }

  // Commit transfers both image and entry tag together. Retired must be an
  // empty, distinct owner: the caller keeps the old mapping alive as long as
  // backend/scheduler teardown requires. Rejection has no side effects on any
  // owner or tag. Success cannot allocate or invoke any image destructors.
  [[nodiscard]] bool commit(std::unique_ptr<Image>& active, EntryTag& active_tag,
                            std::unique_ptr<Image>& retired) noexcept {
    if (!active || !matches(*active) || retired || &active == &retired) return false;
    retired = std::move(active);
    active = std::move(next_);
    active_tag = entry_;
    source_ = nullptr;
    entry_ = EntryTag{};
    return true;
  }

  // Discard only the unpublished replacement; never change active ownership.
  void cancel() noexcept {
    next_.reset();
    source_ = nullptr;
    entry_ = EntryTag{};
  }

 private:
  const Image* source_ = nullptr;
  std::unique_ptr<Image> next_;
  EntryTag entry_{};
};

}  // namespace cider::api
