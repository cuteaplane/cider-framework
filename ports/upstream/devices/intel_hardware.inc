// SPDX-License-Identifier: GPL-3.0-or-later
// Included inside iokit.cpp, where the private registry types are defined.
namespace intel_hardware {
int display = -1;
std::string directory;

void attach() {
  const char* path = std::getenv("CIDER_INTEL_HARDWARE");
  if (!path || !*path || dm::translated() || !identity::mac()) return;
  directory = path;
  int fd = open((directory + "/registry.bin").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return;
  struct stat st{};
  std::vector<uint8_t> buf;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (1 << 20))
    buf.resize(st.st_size);
  ssize_t size = read(fd, buf.data(), buf.size());
  close(fd);
  Value root;
  if (size <= 0 || size_t(size) != buf.size() || !BinParser(buf.data(), buf.size()).parse(&root))
    return;
  if (const Value* devices = root.get("devices")) {
    size_t first = g_nodes.size();
    uint64_t last = 0;
    for (const auto& n : g_nodes) last = std::max(last, n.id);
    for (const Value& item : devices->arr) {
      int idx = add_node(item, 0);
      g_nodes[0].children.push_back(idx);
      g_nodes[0].planes |= g_nodes[idx].planes & 4;
    }
    for (size_t i = first; i < g_nodes.size(); ++i) g_nodes[i].id = ++last;
  }
  const Value* backlight = root.get("backlight");
  if (!backlight || !backlight->b) return;
  for (size_t i = 0; i < g_nodes.size(); ++i) {
    Node& n = g_nodes[i];
    if (n.cls != "AppleDisplay") continue;
    display = static_cast<int>(i);
    n.cls = "AppleBacklightDisplay";
    n.chain.insert(n.chain.begin(), n.cls);
    Value cls;
    cls.t = Value::kString;
    cls.s = n.cls;
    set_prop(n.props, "IOClass", cls);
    break;
  }
}

void parameters(Value& props) {
  // A single byte maintained by the host. Never block registry matching on a control RPC.
  int fd = open((directory + "/brightness").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return;
  uint8_t percent = 0;
  ssize_t count = read(fd, &percent, 1);
  close(fd);
  if (count != 1 || percent > 100) return;
  Value range, params;
  set_prop(range, "min", make_num(0, 32));
  set_prop(range, "max", make_num(100, 32));
  set_prop(range, "value", make_num(percent, 32));
  set_prop(params, "brightness", std::move(range));
  set_prop(props, "IODisplayParameters", std::move(params));
}

int32_t set_parameters(const Value& props) {
  const Value* params = props.get("IODisplayParameters");
  const Value* level = (params ? params : &props)->get("brightness");
  if (!level) return kIOReturnUnsupported;
  if (level->t == Value::kDict) level = level->get("value");
  if (!level || level->t != Value::kNumber || level->integer() > 100) return kIOReturnBadArgument;
  auto percent = std::max<uint64_t>(1, level->integer());
  return cider::upstream::intel_hardware::apply("brightness " + std::to_string(percent))
             ? 0 : kIOReturnError;
}
}  // namespace intel_hardware
