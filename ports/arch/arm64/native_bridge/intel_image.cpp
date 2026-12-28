// SPDX-License-Identifier: GPL-3.0-or-later
#include "intel_image.h"

#include "export_trie.h"
#include "replacement_registry.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <vector>

namespace cider::unrosetta2::native {
namespace {

constexpr size_t page = 4096;
using Bytes = std::span<const uint8_t>;

struct MainFile {
  int fd;
  const cache::DscMappingPlan& plan;
  ~MainFile() { if (fd >= 0) close(fd); }

  bool read(uint64_t offset, std::span<uint8_t> out) const {
    if (offset > INT64_MAX - out.size()) return false;
    while (!out.empty()) {
      ssize_t n = pread(fd, out.data(), out.size(), static_cast<off_t>(offset));
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return false;
      out = out.subspan(n);
      offset += n;
    }
    return true;
  }

  // In the supported profile both __TEXT and __LINKEDIT live in the main
  // cache. Reject any other layout instead of guessing subcache offsets.
  bool read_va(uint64_t va, std::span<uint8_t> out, bool code) const {
    using P = api::MemoryProtection;
    const auto prot = code ? P::read | P::execute : P::read;
    for (size_t i = 0; i < plan.entry_count; ++i) {
      const auto& m = plan.entries[i];
      if (m.source_index || m.initial_protection != prot ||
          !m.range.contains_range(va, out.size())) continue;
      const uint64_t delta = va - m.range.start;
      if (delta > m.file_size || out.size() > m.file_size - delta ||
          delta > UINT64_MAX - m.file_offset) return false;
      return read(m.file_offset + delta, out);
    }
    return false;
  }
};

// All fixed-width fields below are little-endian, read after bounding the
// containing table or load command. x86_64 permits unaligned file offsets.
template <class T>
T field(Bytes data, size_t offset) {
  T value;
  std::memcpy(&value, data.data() + offset, sizeof(value));
  return value;
}

uint64_t find_image(const MainFile& file, const cache::DscHeader& h, std::string_view name) {
  std::vector<uint8_t> index(128 * 1024);
  if (!file.read(0, index) || h.images_offset > index.size() ||
      h.images_count > (index.size() - h.images_offset) / 32) return 0;
  for (size_t i = 0; i < h.images_count; ++i) {
    size_t pos = h.images_offset + i * 32;
    size_t path = field<uint32_t>(index, pos + 24);
    if (path >= index.size() || name.size() >= index.size() - path) continue;
    if (!index[path + name.size()] &&
        !std::memcmp(index.data() + path, name.data(), name.size()))
      return field<uint64_t>(index, pos);
  }
  return 0;
}

bool read_exports(const MainFile& file, uint64_t base, std::vector<uint8_t>& trie) {
  std::array<uint8_t, page> header;
  if (!file.read_va(base, header, true) || field<uint32_t>(header, 0) != 0xfeedfacf ||
      field<uint32_t>(header, 4) != 0x01000007) return false;
  const uint32_t count = field<uint32_t>(header, 16);
  const uint32_t bytes = field<uint32_t>(header, 20);
  if (bytes > header.size() - 32) return false;
  Bytes commands = Bytes(header).subspan(32, bytes);
  uint64_t link_va = 0, link_off = 0, link_size = 0;
  uint32_t offset = 0, size = 0;
  for (uint32_t i = 0; i < count; ++i) {
    if (commands.size() < 8) return false;
    const auto kind = field<uint32_t>(commands, 0);
    const auto len = field<uint32_t>(commands, 4);
    if (len < 8 || len > commands.size()) return false;
    Bytes cmd = commands.first(len);
    if (kind == 0x19 && len >= 72 && !std::memcmp(cmd.data() + 8, "__LINKEDIT", 11)) {
      link_va = field<uint64_t>(cmd, 24);
      link_off = field<uint64_t>(cmd, 40);
      link_size = field<uint64_t>(cmd, 48);
    } else if (kind == 0x80000033 && len >= 16) {  // LC_DYLD_EXPORTS_TRIE
      offset = field<uint32_t>(cmd, 8);
      size = field<uint32_t>(cmd, 12);
    } else if ((kind == 0x22 || kind == 0x80000022) && len >= 48 && !size) {
      offset = field<uint32_t>(cmd, 40);  // LC_DYLD_INFO[_ONLY]
      size = field<uint32_t>(cmd, 44);
    }
    commands = commands.subspan(len);
  }
  if (!commands.empty() || !link_va || !size || size > 1024 * 1024 || offset < link_off)
    return false;
  const uint64_t delta = offset - link_off;
  if (delta > link_size || size > link_size - delta || delta > UINT64_MAX - link_va)
    return false;
  trie.resize(size);
  return file.read_va(link_va + delta, trie, false);
}

}  // namespace

IntelImage::~IntelImage() {
  if (pages_) munmap(pages_, size_);
}

std::unique_ptr<IntelImage> IntelImage::load(const std::string& path, std::string& error) {
  error.clear();
  cache::DscSharedCache dsc;
  cache::DscMappingPlan plan;
  const auto status = cache::load_shared_cache_plan(path, dsc, plan);
  if (status != cache::DscStatus::ok) {
    error = std::string("Intel DSC: ") + cache::status_name(status);
    return {};
  }
  auto* profile = select_profile(dsc);
  if (!profile || sysconf(_SC_PAGESIZE) != page) {
    error = "unsupported Intel cache or host";
    return {};
  }
  MainFile file{open(path.c_str(), O_RDONLY | O_CLOEXEC), plan};
  const auto base = find_image(file, dsc.main.header, profile->image);
  std::vector<uint8_t> trie;
  if (!base || base % page || !read_exports(file, base, trie)) {
    error = "invalid Intel platform image or exports";
    return {};
  }

  std::unique_ptr<IntelImage> image(new IntelImage);
  image->size_ = profile->move.bytes + profile->fill.bytes;
  void* raw = mmap(nullptr, image->size_, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED) {
    error = "cannot allocate Intel leaf snapshot";
    return {};
  }
  image->pages_ = static_cast<uint8_t*>(raw);
  auto copy_leaf = [&](const Leaf& leaf, uint8_t* dest, uintptr_t& entry) {
    auto symbol = find_export(trie, leaf.symbol);
    if (!symbol || symbol->reexport || symbol->value != leaf.image_offset ||
        symbol->value > UINT64_MAX - base) return false;
    const size_t within = leaf.image_offset % page;
    std::span<uint8_t> pages(dest, leaf.bytes);
    if (!file.read_va(base + leaf.image_offset - within, pages, true) ||
        !verify_pages(leaf, pages)) return false;
    entry = reinterpret_cast<uintptr_t>(dest + within);
    return true;
  };
  if (!copy_leaf(profile->move, image->pages_, image->move_) ||
      !copy_leaf(profile->fill, image->pages_ + profile->move.bytes, image->fill_)) {
    error = "unrecognized Intel leaf export or page digest";
    return {};
  }
  if (mprotect(raw, image->size_, PROT_READ | PROT_EXEC) != 0) {
    error = "cannot seal Intel leaf snapshot RX";
    return {};
  }
  return image;
}

}  // namespace cider::unrosetta2::native
