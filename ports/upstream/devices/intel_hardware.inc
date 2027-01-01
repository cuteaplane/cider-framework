// SPDX-License-Identifier: GPL-3.0-or-later
// Included inside iokit.cpp, where the private registry types are defined.
namespace intel_hardware {
int display = -1;
std::string directory;
bool live = false;

struct Revision {
  ino_t inode = 0;
  time_t seconds = 0;
  long nanos = 0;
  bool operator==(const Revision&) const = default;
};

bool read_registry(Value& root, Revision& current) {
  const std::string path = directory + "/registry.bin";
  struct stat st{};
  if (stat(path.c_str(), &st)) return false;
  auto revision = [&] { return Revision{st.st_ino, st.st_mtim.tv_sec, st.st_mtim.tv_nsec}; };
  if (revision() == current) return false;
  int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return false;
  std::vector<uint8_t> buf;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (1 << 20))
    buf.resize(st.st_size);
  ssize_t size = read(fd, buf.data(), buf.size());
  close(fd);
  if (size <= 0 || size_t(size) != buf.size() || !BinParser(buf.data(), buf.size()).parse(&root))
    return false;
  current = revision();
  return true;
}

void attach() {
  const char* path = std::getenv("CIDER_INTEL_HARDWARE");
  if (!path || !*path || dm::translated() || !identity::mac()) return;
  directory = path;
  Value root;
  Revision revision;
  if (!read_registry(root, revision)) return;
  if (const Value* enabled = root.get("live")) live = enabled->b;
  if (live) g_nodes[0].planes |= 4;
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
