// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "arch/arm64/contract/adapter.h"
#include "exec_service.h"
#include "darwin.h"

#include <new>
#include <type_traits>
#include <utility>

namespace cider::unrosetta2::exec {

// At a serialized syscall boundary, prepare the isolated image's execution
// engine and CPU frame, then caller-owned guest-only state. No old backend,
// descriptor or scheduler mutation is allowed before ownership commit.
// The factory and state preparation may fail; publish_state must not fail
// and is the only place to replace old process state/close CLOEXEC FDs.
template<class Factory, class PrepareState, class PublishState>
int replace_staged(Transaction& transaction, std::unique_ptr<Guest>& active,
                   ImageTag& active_tag, std::unique_ptr<Engine>& active_engine,
                   thread::CpuContext& active_cpu, Factory&& create,
                   PrepareState&& prepare_state, PublishState&& publish_state) {
  namespace d = idroid::darwin;
  static_assert(std::is_nothrow_invocable_v<PublishState, Guest&, const ImageTag&,
                                            const thread::CpuContext&>);
  struct Cancel {
    Transaction& transaction;
    ~Cancel() { transaction.cancel(); }
  } cancel{transaction};  // release candidate only after candidate backend
  if (!active || !transaction.matches(*active) || !active_engine) return d::EINVAL_;
  Guest* candidate = transaction.candidate();
  const ImageTag* tag = transaction.candidate_tag();
  if (!candidate || !tag || candidate->thread || candidate->observer) return d::EINVAL_;

  thread::CpuContext next_cpu{};
  api::EnterRequest enter{};
  enter.arch_slice = tag->entry_slice;
  enter.entry_rip = candidate->pc;
  enter.stack_pointer = candidate->sp;
  enter.tsd_base = candidate->tsd;
  if (contract::enter_context(*candidate, enter, next_cpu) != api::ExecStatus::ok)
    return d::EINVAL_;

  std::unique_ptr<Engine> next_engine;
  try {
    next_engine = create(*candidate);
    if (!next_engine || next_engine->prepare_context(next_cpu)) return d::EIO_;
    if (int err = prepare_state(*candidate, *tag, next_cpu)) return err;
  } catch (const std::bad_alloc&) {
    return d::ENOMEM_;
  }

  std::unique_ptr<Guest> retired;
  if (!transaction.commit(active, active_tag, retired)) return d::EINVAL_;
  // Retired mappings must live until the old backend has detached its
  // observer; the new backend already refers to the stable candidate Guest.
  active_engine.reset();
  active_engine = std::move(next_engine);
  active_cpu = next_cpu;
  publish_state(*active, active_tag, active_cpu);
  return 0;
}

}  // namespace cider::unrosetta2::exec
