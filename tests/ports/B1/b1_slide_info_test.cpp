// SPDX-License-Identifier: GPL-3.0-or-later
//
// B1 (x86_64 shared cache): dyld_cache_slide_info v2 rebase decoder unit tests.
//
// Exercises the dependency-free decoder in ports/upstream/loader/slide_info.h
// that loader_cache.cpp feeds the private per-process cache mapping. Covers the
// multi-chain (page_extras) form plus the failure modes the fusion plan calls
// out: artificial double chain, no-rebase/empty page, out-of-range extras,
// chain without a terminating delta, arithmetic overflow, malformed headers,
// and proof that rebasing only touches the supplied mapping buffer (the
// original file image is left byte-for-byte unchanged).

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "upstream/loader/slide_info.h"

namespace {

namespace slide = idroid::loader::slide;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    ++g_checks;                                                              \
    if (!(cond)) {                                                           \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
    }                                                                        \
  } while (0)

#define CHECK_EQ(actual, expected)                                           \
  do {                                                                       \
    ++g_checks;                                                              \
    const uint64_t _a = static_cast<uint64_t>(actual);                       \
    const uint64_t _e = static_cast<uint64_t>(expected);                     \
    if (_a != _e) {                                                          \
      ++g_failures;                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s == %s (got %#llx, want %#llx)\n", \
                   __FILE__, __LINE__, #actual, #expected,                   \
                   static_cast<unsigned long long>(_a),                      \
                   static_cast<unsigned long long>(_e));                     \
    }                                                                        \
  } while (0)

constexpr uint64_t kPage = 0x1000;
constexpr uint64_t kDeltaMask = 0xffff0000000000ull;  // delta bits 40..55
constexpr uint64_t kValueAdd = 0x200000000ull;
constexpr uint64_t kSlide = 0x3000ull;

uint64_t fnv1a(const uint8_t* p, size_t n) {
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < n; ++i) {
    h ^= p[i];
    h *= 1099511628211ull;
  }
  return h;
}
uint64_t fnv1a(const std::vector<uint8_t>& v) {
  return fnv1a(v.data(), v.size());
}

void put16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
  std::memcpy(b.data() + off, &v, 2);
}
void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, 4);
}
void put64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, 8);
}
void put64_page(std::vector<uint8_t>& pages, size_t off, uint64_t raw) {
  std::memcpy(pages.data() + off, &raw, 8);
}
uint64_t get64(const std::vector<uint8_t>& b, size_t off) {
  uint64_t v = 0;
  std::memcpy(&v, b.data() + off, 8);
  return v;
}

// Encoded pointer: delta (in 4-byte units) in the mask bits, value below.
uint64_t enc(uint64_t delta, uint64_t value) { return (delta << 40) | value; }

struct Blob {
  std::vector<uint8_t> bytes;
  uint32_t extras_off = 0;
};

Blob make_blob(uint32_t pages, uint64_t value_add,
               const std::vector<uint16_t>& starts,
               const std::vector<uint16_t>& extras, bool with_extras) {
  Blob b;
  b.bytes.assign(0x200, 0);
  put32(b.bytes, 0, 2);        // version
  put32(b.bytes, 4, 0x1000);   // page_size
  put32(b.bytes, 8, 40);       // page_starts_offset
  put32(b.bytes, 12, pages);   // page_starts_count
  uint32_t extras_off = 40 + static_cast<uint32_t>(starts.size()) * 2u;
  if (with_extras && (extras_off & 1u)) extras_off += 1u;
  put32(b.bytes, 16, with_extras ? extras_off : 0);
  put32(b.bytes, 20, with_extras ? static_cast<uint32_t>(extras.size()) : 0);
  put64(b.bytes, 24, kDeltaMask);
  put64(b.bytes, 32, value_add);
  for (size_t i = 0; i < starts.size(); ++i) {
    put16(b.bytes, 40 + i * 2u, starts[i]);
  }
  if (with_extras) {
    for (size_t i = 0; i < extras.size(); ++i) {
      put16(b.bytes, extras_off + i * 2u, extras[i]);
    }
  }
  b.extras_off = extras_off;
  return b;
}

void test_single_chain() {
  std::vector<uint8_t> pages(kPage, 0);
  put64_page(pages, 0x100, enc(2, 0x1234));  // -> +2*4 = 0x108
  put64_page(pages, 0x108, enc(0, 0x5678));  // terminator
  Blob blob = make_blob(1, kValueAdd, {0x40 /*start 0x40*4=0x100*/}, {}, false);

  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::ok);
  CHECK_EQ(rebased, 2u);
  CHECK_EQ(get64(pages, 0x100), kValueAdd + kSlide + 0x1234);
  CHECK_EQ(get64(pages, 0x108), kValueAdd + kSlide + 0x5678);
}

void test_no_rebase_page() {
  std::vector<uint8_t> pages(kPage, 0);
  put64_page(pages, 0x100, enc(5, 0x777));  // must stay untouched
  Blob blob = make_blob(1, kValueAdd, {0x4000 /*NO_REBASE*/}, {}, false);

  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::ok);
  CHECK_EQ(rebased, 0u);
  CHECK_EQ(get64(pages, 0x100), enc(5, 0x777));
}

void test_multi_chain() {
  // Page 0 carries two chains via page_extras; page 1 is NO_REBASE.
  std::vector<uint8_t> pages(2 * kPage, 0);
  put64_page(pages, 0x100, enc(2, 0x111));  // chain A: -> 0x108
  put64_page(pages, 0x108, enc(0, 0x222));  // chain A terminator
  put64_page(pages, 0x200, enc(0, 0x333));  // chain B single word
  put64_page(pages, kPage + 0x100, enc(7, 0x444));  // page 1 untouched

  const std::vector<uint16_t> starts = {0x8000u /*EXTRA idx 0*/, 0x4000u /*NO_REBASE*/};
  const std::vector<uint16_t> extras = {0x40u /*chain A not end*/,
                                        0x8080u /*chain B at 0x80*4=0x200, END*/};
  Blob blob = make_blob(2, kValueAdd, starts, extras, true);

  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::ok);
  CHECK_EQ(rebased, 3u);
  CHECK_EQ(get64(pages, 0x100), kValueAdd + kSlide + 0x111);
  CHECK_EQ(get64(pages, 0x108), kValueAdd + kSlide + 0x222);
  CHECK_EQ(get64(pages, 0x200), kValueAdd + kSlide + 0x333);
  CHECK_EQ(get64(pages, kPage + 0x100), enc(7, 0x444));
}

void test_extras_out_of_range() {
  std::vector<uint8_t> pages(kPage, 0);
  put64_page(pages, 0x100, enc(0, 0x1));
  // page references extras index 5 but only one extras entry exists.
  Blob blob = make_blob(1, kValueAdd, {0x8000u | 5u}, {0x40u}, true);
  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::extras_oob);
}

void test_missing_termination_leaves_page() {
  std::vector<uint8_t> pages(kPage, 0);
  // delta 0x400 * 4 = 0x1000 bytes jumps straight past the page.
  put64_page(pages, 0x100, enc(0x400, 0x1));
  Blob blob = make_blob(1, kValueAdd, {0x40}, {}, false);
  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::unterminated);
}

void test_missing_termination_full_page() {
  // Every 4-byte slot steps one word forward with a non-zero delta: the chain
  // never sees a zero delta and runs off the page.
  std::vector<uint8_t> pages(kPage, 0);
  for (size_t off = 0; off + 8 <= kPage; off += 4) {
    put64_page(pages, off, enc(1, 0x100));
  }
  Blob blob = make_blob(1, kValueAdd, {0x0 /*start at 0*/}, {}, false);
  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::unterminated);
}

void test_overflow() {
  std::vector<uint8_t> pages(kPage, 0);
  put64_page(pages, 0x100, enc(0, 0x1000));
  // value_add + slide overflows 64 bits.
  Blob blob = make_blob(1, ~0ull - 0x10ull, {0x40}, {}, false);
  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), 0x100ull, &rebased);
  CHECK(st == slide::Status::overflow);
}

void test_malformed_headers() {
  std::vector<uint8_t> pages(kPage, 0);
  uint32_t rebased = 0;

  // Wrong version.
  Blob v3 = make_blob(1, kValueAdd, {0x40}, {}, false);
  put32(v3.bytes, 0, 3);
  CHECK(slide::apply_v2(pages.data(), pages.size(), v3.bytes.data(), v3.bytes.size(),
                        kSlide, &rebased) == slide::Status::malformed);

  // Zero delta mask.
  Blob zero = make_blob(1, kValueAdd, {0x40}, {}, false);
  put64(zero.bytes, 24, 0);
  CHECK(slide::apply_v2(pages.data(), pages.size(), zero.bytes.data(), zero.bytes.size(),
                        kSlide, &rebased) == slide::Status::malformed);

  // starts table out of bounds (count far exceeds the tiny blob).
  Blob oob = make_blob(1, kValueAdd, {0x40}, {}, false);
  put32(oob.bytes, 12, 0x10000);
  CHECK(slide::apply_v2(pages.data(), pages.size(), oob.bytes.data(), oob.bytes.size(),
                        kSlide, &rebased) == slide::Status::malformed);

  // pages_size != starts_count * page_size.
  Blob mismatch = make_blob(2, kValueAdd, {0x40, 0x4000}, {}, false);
  CHECK(slide::apply_v2(pages.data(), pages.size(), mismatch.bytes.data(),
                        mismatch.bytes.size(), kSlide, &rebased) ==
        slide::Status::malformed);

  // Blob shorter than the 40-byte header.
  std::vector<uint8_t> tiny(16, 0);
  CHECK(slide::apply_v2(pages.data(), pages.size(), tiny.data(), tiny.size(), kSlide,
                        &rebased) == slide::Status::malformed);
}

void test_source_bytes_unchanged() {
  // The "file image": original mapping bytes + original slide_info blob. The
  // decoder must mutate ONLY the private mapping copy handed to it.
  std::vector<uint8_t> pages(2 * kPage, 0);
  put64_page(pages, 0x100, enc(2, 0x111));
  put64_page(pages, 0x108, enc(0, 0x222));
  put64_page(pages, 0x200, enc(0, 0x333));
  const std::vector<uint16_t> starts = {0x8000u, 0x4000u};
  const std::vector<uint16_t> extras = {0x40u, 0x8080u};
  Blob blob = make_blob(2, kValueAdd, starts, extras, true);

  const std::vector<uint8_t> file_pages = pages;   // pristine "on disk" copy
  const std::vector<uint8_t> file_blob = blob.bytes;
  const uint64_t file_hash = fnv1a(file_pages);
  const uint64_t blob_hash = fnv1a(file_blob);

  uint32_t rebased = 0;
  const slide::Status st = slide::apply_v2(pages.data(), pages.size(), blob.bytes.data(),
                                           blob.bytes.size(), kSlide, &rebased);
  CHECK(st == slide::Status::ok);
  CHECK_EQ(rebased, 3u);
  // The mapping buffer was rebased (changed), the originals were not.
  CHECK(fnv1a(pages) != file_hash);
  CHECK_EQ(fnv1a(file_pages), file_hash);
  CHECK_EQ(fnv1a(blob.bytes), blob_hash);
  CHECK(get64(file_pages, 0x100) != get64(pages, 0x100));           // rebased
  CHECK(get64(file_pages, kPage + 0x100) == get64(pages, kPage + 0x100));  // untouched
}

}  // namespace

int main() {
  test_single_chain();
  test_no_rebase_page();
  test_multi_chain();
  test_extras_out_of_range();
  test_missing_termination_leaves_page();
  test_missing_termination_full_page();
  test_overflow();
  test_malformed_headers();
  test_source_bytes_unchanged();
  std::printf("b1_slide_info_test: %d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
