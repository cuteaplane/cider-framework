// SPDX-License-Identifier: GPL-3.0-or-later
// Included after the native matching/interest notification implementation.
namespace intel_hardware {
std::mutex refresh_lock;
std::shared_ptr<Snapshot> published_tree;
std::atomic<int64_t> next_check{0};
Revision revision;
bool watching = false;

bool decode(Snapshot& tree, const Value& item, int parent) {
  const Value *slot = item.get("slot"), *gen = item.get("generation");
  if (!slot || slot->num >= 1024 || !gen || !gen->num || gen->num > UINT32_MAX) return false;
  const auto offset = size_t(slot->num);
  const int index = int(g_nodes.base_size() + offset);
  if (tree.nodes.size() <= offset) tree.nodes.resize(offset + 1);
  if (tree.nodes[offset].planes) return false;
  Node n;
  n.parent = parent;
  n.generation = uint32_t(gen->num);
  n.id = 0xf0000000u + offset;
  if (const Value* name = item.get("name")) n.name = name->s;
  if (const Value* cls = item.get("class")) n.cls = cls->s;
  if (const Value* props = item.get("props")) n.props = *props;
  if (const Value* chain = item.get("chain"))
    for (const auto& c : chain->arr) n.chain.push_back(c.s);
  if (const Value* planes = item.get("planes")) n.planes = int(planes->num);
  if (n.cls.empty() || !(n.planes & 1)) return false;
  tree.nodes[offset] = std::move(n);
  tree.order.push_back(index);
  if (!parent) tree.roots.push_back(index);
  else tree.nodes[parent - g_nodes.base_size()].children.push_back(index);
  if (const Value* children = item.get("children"))
    for (const Value& child : children->arr)
      if (!decode(tree, child, index)) return false;
  return true;
}

struct Pin {
  Snapshot* previous = view;
  std::shared_ptr<Snapshot> owner;
  explicit Pin(std::shared_ptr<Snapshot> tree) : owner(std::move(tree)) { view = owner.get(); }
  ~Pin() { view = previous; }
};

void refresh() {
  if (!live) return;
  using namespace std::chrono;
  int64_t now = duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
  if (next_check.load(std::memory_order_relaxed) > now) return;
  std::unique_lock lock(refresh_lock, std::try_to_lock);
  if (!lock || next_check.load() > now) return;
  next_check.store(now + 100);
  Value root;
  Revision current = revision;
  if (!read_registry(root, current)) return;
  const Value* devices = root.get("devices");
  if (!devices || devices->t != Value::kArray) return;
  auto next = std::make_shared<Snapshot>();
  for (const Value& item : devices->arr)
    if (!decode(*next, item, 0)) return;

  std::lock_guard guard(g_iter_lock);
  auto old = published_tree;
  auto changed = [](const std::shared_ptr<Snapshot>& other, int index) {
    size_t i = index - g_nodes.base_size();
    return !other || i >= other->nodes.size() ||
           other->nodes[i].generation != g_nodes[index].generation;
  };
  if (old) {
    Pin pin(old);
    for (auto i = old->order.rbegin(); i != old->order.rend(); ++i)
      if (changed(next, *i)) service_changed(*i, false);
  }
  published_tree = next;
  revision = current;
  Pin pin(next);
  for (int index : next->order)
    if (changed(old, index)) service_changed(index, true);
}

std::shared_ptr<Snapshot> acquire() {
  if (!live) return {};
  refresh();
  std::lock_guard guard(g_iter_lock);
  return published_tree;
}

bool watches(const Value* provider) {
  if (!live) return false;
  if (!provider) return true;
  const auto& cls = provider->s;
  return cls == "IOService" || cls == "IORegistryEntry" || cls.starts_with("IOUSB") ||
         cls.starts_with("AppleUSB") || cls.starts_with("IOBluetooth");
}

// Called under g_iter_lock. Only processes with listeners need an idle watcher.
void monitor() {
  if (watching || !live) return;
  pthread_t tid;
  auto worker = [](void*) -> void* {
    for (;;) {
      usleep(125000);
      refresh();
      std::lock_guard guard(g_iter_lock);
      bool active = false;
      for (const auto& m : g_matching)
        if (watches(m.filter.get("IOProviderClass")) && ipc::io_interest_alive(m.notifier)) active = true;
      for (const auto& c : g_interest)
        if (size_t(c.node) >= g_nodes.base_size() && ipc::io_interest_alive(c.notifier)) active = true;
      if (!active) { watching = false; return nullptr; }
    }
  };
  if (!create_host_thread(&tid, nullptr, worker, nullptr)) {
    watching = true;
    pthread_detach(tid);
  }
}
}  // namespace intel_hardware
