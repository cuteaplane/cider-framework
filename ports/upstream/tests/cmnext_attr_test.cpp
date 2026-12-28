// SPDX-License-Identifier: GPL-3.0-or-later
//
// K8 regression: kernel/bsd_fs.cpp do_getattrlist extended-common attributes.
//
// Darwin (xnu <sys/attr.h>): FSOPT_ATTR_CMN_EXTENDED (0x20) makes the attrlist
// forkattr FIELD carry CMNEXT bits; ATTR_CMNEXT_NOFIRMLINKPATH (0x20) returns an
// attrreference_t (offset relative to the reference's own address, length
// including NUL) to the canonical path without firmlink expansion; RELPATH (0x4)
// is the mount-relative path. fseventsd asks exactly for NOFIRMLINKPATH on each
// volume and reads it at buf+24.
//
// Drives the REAL kernel do_getattrlist via idroid::trap::bsd(B_getattrlist).
// Attributes are dereferenced only when actually returned and in range.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <ucontext.h>

#include "commpage.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "fileport.h"
#include "gen/trap_names.inc"
#include "iokit.h"
#include "iosurface.h"
#include "ipc.h"
#include "log.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "threads.h"
#include "trap.h"

namespace {
struct AttrList {
  uint16_t bitmapcount, reserved;
  uint32_t commonattr, volattr, dirattr, fileattr, forkattr;
};
static_assert(sizeof(AttrList) == 24, "Darwin attrlist_t is 24 bytes");

constexpr uint32_t kBitmapCount = 5;
constexpr uint32_t kReturned = 0x80000000u;
constexpr uint32_t kName = 0x00000001u;
constexpr uint32_t kFullPath = 0x08000000u;
constexpr uint64_t kNoFollow = 0x1u;
constexpr uint64_t kReportFullSize = 0x4u;
constexpr uint64_t kAttrCmnExtended = 0x20u;
constexpr uint32_t kCmnextRelPath = 0x4u;
constexpr uint32_t kCmnextNoFirmlinkPath = 0x20u;

int g_checks = 0, g_fail = 0;
void check(bool ok, const char* what) {
  ++g_checks;
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_fail;
  }
}

uint8_t g_buf[1056];
struct Reply { int err; uint32_t total, ret[5]; const uint8_t* buf; };

Reply run(idroid::trap::Ctx& ctx, const char* path, const AttrList& al, uint64_t size,
          uint64_t opts) {
  std::memset(g_buf, 0xAA, sizeof g_buf);
  uint64_t a[8] = {reinterpret_cast<uint64_t>(path),
                   reinterpret_cast<uint64_t>(const_cast<AttrList*>(&al)),
                   reinterpret_cast<uint64_t>(g_buf), size, opts, 0, 0, 0};
  idroid::trap::Sys s = idroid::trap::bsd(ctx, idroid::gen::B_getattrlist, a);
  Reply r{s.err, 0, {0, 0, 0, 0, 0}, g_buf};
  if (s.err == 0 && size >= 4) {
    std::memcpy(&r.total, g_buf, 4);
    if (size >= 24) std::memcpy(r.ret, g_buf + 4, 20);
  }
  return r;
}

// {offset,length} at absolute offset `at`; true iff valid and in range.
bool ref_at(const Reply& r, long at, char* out, size_t cap, int32_t* off_out,
            uint32_t* len_out, bool* nul) {
  if (r.err != 0 || (uint64_t)(at + 8) > r.total) return false;
  int32_t off = 0; uint32_t len = 0;
  std::memcpy(&off, r.buf + at, 4);
  std::memcpy(&len, r.buf + at + 4, 4);
  long s = at + off;
  if (!(len > 0 && len <= 1024 && s >= 0 && s + (long)len <= (long)r.total)) return false;
  size_t n = len < cap ? len : cap - 1;
  std::memcpy(out, r.buf + s, n);
  out[n] = 0;
  if (off_out) *off_out = off;
  if (len_out) *len_out = len;
  if (nul) *nul = (out[len - 1] == 0);
  return true;
}

bool is_path(const Reply& r, long at, const char* want, int32_t want_off = -1) {
  char s[300]; int32_t off; uint32_t len; bool nul;
  if (!ref_at(r, at, s, sizeof s, &off, &len, &nul)) return false;
  bool ok = nul && std::strcmp(s, want) == 0 && len == std::strlen(want) + 1;
  if (want_off >= 0 && off != want_off) ok = false;
  return ok;
}

const void* memfind(const void* h, size_t n, const void* nd, size_t nn) {
  const uint8_t* p = static_cast<const uint8_t*>(h);
  if (nn == 0 || n < nn) return nullptr;
  for (size_t i = 0; i + nn <= n; ++i)
    if (std::memcmp(p + i, nd, nn) == 0) return p + i;
  return nullptr;
}
}  // namespace

int main() {
  char dir[] = "/tmp/cider-cmnext-test-XXXXXX";
  char* root = mkdtemp(dir);
  if (!root) { std::perror("mkdtemp"); return 2; }
  std::string sub = std::string(root) + "/sub";
  mkdir(sub.c_str(), 0755);
  std::string lnk = std::string(root) + "/lnk";
  symlink("/sub", lnk.c_str());

  idroid::path::set_shm_parent(root);
  idroid::path::set_root(root);
  idroid::darwin::g_macos_ssv = true;
  idroid::log_init();
  idroid::shm::init();
  idroid::cpu_topo::init();
  idroid::threads::qos_nice_init();
  idroid::trap::init_status_lock();
  idroid::trap::init_ino_cache();
  idroid::iokit::init_panel_power();
  idroid::iokit::init();
  idroid::ipc::init(100);
  idroid::proc::init_first(100);
  idroid::fileport::init();
  idroid::memobj::init();
  idroid::iosurface::init();
  idroid::iokit::init_input();
  ucontext_t uc{};
  idroid::trap::Ctx ctx{&uc, nullptr};

  AttrList base{};
  base.bitmapcount = kBitmapCount;
  base.commonattr = kReturned;  // fseventsd: RETURNED only, no other common attrs

  // V1 original request: common=RETURNED, group5=NOFIRMLINKPATH, opts=EXTENDED, "/".
  AttrList f = base;
  f.forkattr = kCmnextNoFirmlinkPath;
  Reply v1 = run(ctx, "/", f, 1056, kAttrCmnExtended);
  check(v1.err == 0 && v1.total == 36 && v1.ret[4] == kCmnextNoFirmlinkPath,
        "V1 returns 36 bytes with returned.forkattr = NOFIRMLINKPATH");
  check(is_path(v1, 24, "/", 8), "V1 attrref@24 {off=8,len=2} -> \"/\"");

  // V2: the CMNEXT bitmap is invalid without its option, even with RETURNED.
  Reply v2 = run(ctx, "/", f, 1056, 0);
  check(v2.err == idroid::darwin::EINVAL_ && v2.buf[0] == 0xAA,
        "V2 rejects CMNEXT without FSOPT_ATTR_CMN_EXTENDED before copyout");

  // V3 fifth group cleared.
  AttrList no5 = base;
  no5.forkattr = 0;
  Reply v3 = run(ctx, "/", no5, 1056, kAttrCmnExtended);
  check(v3.err == 0 && v3.total == 24 && v3.ret[4] == 0,
        "V3 no group-5 attr -> 24 bytes, nothing packed");

  // V4 NAME control (common attribute at buf+24 still works).
  AttrList nm = base;
  nm.commonattr = kReturned | kName;
  Reply v4 = run(ctx, "/", nm, 1056, 0);
  check(v4.err == 0 && v4.total == 36 && v4.ret[0] == (kReturned | kName),
        "V4 NAME control -> 36 bytes, returned common = RETURNED|NAME");
  check(is_path(v4, 24, "/", 8), "V4 NAME attrref@24 -> \"/\"");

  // V5 NOFIRMLINKPATH on a subdirectory.
  Reply v5 = run(ctx, "/sub", f, 1056, kAttrCmnExtended);
  check(v5.err == 0 && v5.total == 40 && v5.ret[4] == kCmnextNoFirmlinkPath,
        "V5 NOFIRMLINKPATH /sub -> 40 bytes, returned NOFIRMLINKPATH");
  check(is_path(v5, 24, "/sub", 8), "V5 attrref@24 -> \"/sub\"");

  // V6 NOFIRMLINKPATH on a symlink not followed (NOFOLLOW): the link's path.
  Reply v6 = run(ctx, "/lnk", f, 1056, kAttrCmnExtended | kNoFollow);
  check(v6.err == 0 && v6.total == 40 && v6.ret[4] == kCmnextNoFirmlinkPath,
        "V6 NOFIRMLINKPATH /lnk (NOFOLLOW) -> 40 bytes, returned NOFIRMLINKPATH");
  check(is_path(v6, 24, "/lnk", 8), "V6 attrref@24 -> \"/lnk\" (link not followed)");

  // V7 mixed order: common NAME first, then CMNEXT RELPATH then NOFIRMLINKPATH.
  AttrList mixed = base;
  mixed.commonattr = kReturned | kName;
  mixed.forkattr = kCmnextNoFirmlinkPath | kCmnextRelPath;
  Reply v7 = run(ctx, "/sub", mixed, 1056, kAttrCmnExtended);
  check(v7.err == 0 && v7.total == 68 &&
            v7.ret[0] == (kReturned | kName) && v7.ret[4] == (kCmnextNoFirmlinkPath | kCmnextRelPath),
        "V7 mixed -> 68 bytes, returned common|cmnext bits");
  check(is_path(v7, 24, "sub"), "V7 common NAME first @24 -> \"sub\"");
  check(is_path(v7, 32, "/sub", 20), "V7 CMNEXT RELPATH next @32 -> \"/sub\"");
  check(is_path(v7, 40, "/sub"), "V7 CMNEXT NOFIRMLINKPATH last @40 -> \"/sub\"");

  // V8 short buffer without REPORT_FULLSIZE -> truncated length (buffer size).
  Reply v8 = run(ctx, "/", f, 12, kAttrCmnExtended);
  check(v8.err == 0 && v8.total == 12, "V8 short(12) no REPORT_FULLSIZE -> total=12");
  // V9 short buffer with REPORT_FULLSIZE -> full required length.
  Reply v9 = run(ctx, "/", f, 12, kAttrCmnExtended | kReportFullSize);
  check(v9.err == 0 && v9.total == 36,
        "V9 short(12) with REPORT_FULLSIZE -> total=36 (full needed)");

  // V10 no host path leakage.
  Reply v10 = run(ctx, "/sub", f, 1056, kAttrCmnExtended);
  check(v10.err == 0 &&
            memfind(v10.buf, v10.total, root, std::strlen(root)) == nullptr,
        "V10 reply contains no host root prefix (guest path only)");

  if (g_fail) {
    std::fprintf(stderr, "cmnext_attr_test: %d/%d checks failed\n", g_fail, g_checks);
    return 1;
  }
  std::printf("cmnext_attr_test: all %d checks passed\n", g_checks);
  return 0;
}