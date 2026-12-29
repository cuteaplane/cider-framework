// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cider::unrosetta2::profile {

// One host execution lane serves many virtual threads. Only a committed
// image owns a recording. A failed exec leaves the previous recording live.
class Session final {
 public:
  Session(std::string_view path, std::string_view cache_uuid);
  ~Session();
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;
  void replace(std::string_view path, std::string_view cache_uuid);
  void enter(uint32_t port);
  void leave();
};

void after_fork();
void reset_cache();
void block(uint64_t pc, uint32_t fpcr, const void* entry, size_t size,
           uint64_t end_ns, uint64_t elapsed_ns);

enum class Phase : uint32_t { Outside, Engine, Compile, Bridge };

class Scope final {
 public:
  explicit Scope(Phase phase);
  ~Scope();
  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;

 private:
  Phase previous_;
};

}  // namespace cider::unrosetta2::profile
