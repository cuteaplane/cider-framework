// SPDX-License-Identifier: GPL-3.0-or-later
// Base nodes are frozen after load(). A thread serving a registry request pins
// one immutable suffix so it can walk parents, properties and children while a
// monitor publishes the next version. Other kernel paths see only the base.
namespace intel_hardware {
struct Snapshot {
  std::vector<Node> nodes;
  std::vector<int> roots;
  std::vector<int> order;
};
thread_local Snapshot* view = nullptr;

struct NodeTable : std::vector<Node> {
  using Base = std::vector<Node>;
  size_t base_size() const { return Base::size(); }
  size_t size() const { return base_size() + (view ? view->nodes.size() : 0); }
  Node& operator[](size_t i) {
    if (i < base_size()) return Base::operator[](i);
    return view->nodes[i - base_size()];
  }
};
}  // namespace intel_hardware
intel_hardware::NodeTable g_nodes;
