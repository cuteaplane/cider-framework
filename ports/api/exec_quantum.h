// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>

namespace cider::api {

// In-process translated execution boundary; not a versioned wire struct.
// The full architectural continuation remains in the caller's concrete
// Context. This does not pretend that the ABI projection GuestContext is a
// complete register file, or alter the synchronous native ExecBackend V1.
enum class ExecutionStop { Syscall, Fault, Budget };
struct ExecutionQuantumResult {
  ExecutionStop stop = ExecutionStop::Fault;
  const char* error = nullptr;  // borrowed host diagnostic; never guest data
  uint64_t pc = 0;              // guest continuation/fault address
};

// Preparation may load registers into an isolated candidate backend but
// must never execute guest code. Run serializes one bounded quantum; on a
// stopped syscall, fault, or exhausted budget it returns with the concrete
// Context updated. The caller owns scheduling/dispatch and guest mappings.
template<class Backend, class AddressSpace, class Context>
concept ExecutionQuantum = requires(Backend& backend, AddressSpace& guest,
                                    Context& context, const Context& initial,
                                    size_t budget) {
  { backend.prepare_context(initial) } -> std::same_as<const char*>;
  { backend.run(guest, context, budget) } -> std::same_as<ExecutionQuantumResult>;
};

}  // namespace cider::api
