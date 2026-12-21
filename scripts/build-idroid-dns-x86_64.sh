#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# build-idroid-dns-x86_64.sh — 在 Linux 宿主上交叉编译 x86_64 macOS 版 idroid-dns 联网 DNS 桥。
#
# 说明：
#   1. 使用原盘内置的 macOS SDK（默认 $CIDER_FULLROOT/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk）
#      和 clang + lld 编译 guest/dns/idroid-dns.c；
#   2. 修正 Linux ld64.lld 生成的 Mach-O __LINKEDIT 段 vmsize 未按 4KiB 对齐的问题，
#      使 Cider 加载器（validate_segments_and_entry）能够正常执行 /usr/libexec/idroid-dns；
#   3. 幂等执行：输出已存在且不早于源码时默认跳过，传入 --force 强制重编。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SRC="$REPO_ROOT/guest/dns/idroid-dns.c"
OUT="${CIDER_IDROID_DNS_OUT:-$REPO_ROOT/build/guest-dns/idroid-dns-x86_64}"
FORCE=0

while (($#)); do
  case "$1" in
    -o|--output)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: $1 需要输出路径参数" >&2; exit 2; }
      OUT="$2"
      shift 2
      ;;
    --output=*)
      OUT="${1#*=}"
      [[ -n "$OUT" ]] || { echo "ERROR: --output 需要非空路径" >&2; exit 2; }
      shift
      ;;
    --force|-f)
      FORCE=1
      shift
      ;;
    -h|--help)
      echo "用法: $0 [-o|--output 路径] [--force]"
      echo "在 Linux 宿主上使用原盘 macOS SDK 交叉编译并对齐 x86_64 idroid-dns。"
      exit 0
      ;;
    *)
      echo "ERROR: 未知参数: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "$SRC" ]]; then
  echo "ERROR: 找不到源码文件: $SRC" >&2
  exit 2
fi

if [[ "$FORCE" != "1" && -x "$OUT" && "$OUT" -nt "$SRC" ]]; then
  echo "[跳过] x86_64 idroid-dns 已是最新: $OUT"
  exit 0
fi

CLANG_BIN="${CIDER_CLANG:-${CC:-clang}}"
if ! command -v "$CLANG_BIN" >/dev/null 2>&1; then
  echo "ERROR: 找不到 C 编译器: $CLANG_BIN" >&2
  exit 2
fi

# 定位 macOS SDK（优先 CIDER_MACOS_SDK，其次只读合并根 fullroot 内置 CommandLineTools SDK）
SDK="${CIDER_MACOS_SDK:-}"
if [[ -z "$SDK" ]]; then
  FR="${CIDER_FULLROOT:-/tmp/mnt/fullroot}"
  for cand in \
    "$FR/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" \
    "$FR/Library/Developer/CommandLineTools/SDKs/MacOSX15.sdk"; do
    if [[ -d "$cand" ]]; then
      SDK="$cand"
      break
    fi
  done
fi
if [[ -z "$SDK" || ! -d "$SDK" ]]; then
  echo "ERROR: 找不到 macOS SDK（请设置 CIDER_MACOS_SDK 或先挂载 CIDER_FULLROOT）" >&2
  exit 2
fi

mkdir -p "$(dirname "$OUT")"
TMP_BIN="$(mktemp "$(dirname "$OUT")/.idroid-dns-x86_64.XXXXXX")"
cleanup() {
  rm -f -- "$TMP_BIN" "${TMP_BIN}.aligned" 2>/dev/null || true
}
trap cleanup EXIT

# 交叉编译 x86_64 Mach-O；使用 lld 链接器并保留 ad-hoc 代码签名段（LC_CODE_SIGNATURE）。
"$CLANG_BIN" \
  -target x86_64-apple-macos15.0 \
  -isysroot "$SDK" \
  -O2 -Wall -fblocks \
  -framework CoreFoundation -framework SystemConfiguration \
  -fuse-ld=lld -Wl,-adhoc_codesign \
  "$SRC" -o "$TMP_BIN"

# 修正 Mach-O LC_SEGMENT_64 的 vmsize 到 4KiB 页边界对齐。
# Linux ld64.lld 产出的 __LINKEDIT vmsize 仅为实际数据大小（如 0x1c30），
# Cider ports/arch/x86_64/image/dyld_load.cpp 的 validate_segments_and_entry 要求
# (seg.vmsize & (kPageSize - 1)) == 0，否则拒绝加载并返回 ENOEXEC。
# 仅向上对齐 vmsize，不改变 fileoff/filesize/LC_CODE_SIGNATURE，确保签名数据仍在段内。
python3 - "$TMP_BIN" <<'PY'
import os, struct, sys

path = sys.argv[1]
with open(path, 'rb') as f:
    data = bytearray(f.read())

if len(data) < 32:
    sys.exit('ERROR: Mach-O 文件过短')

magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from('<IIIIIIII', data, 0)
if magic != 0xfeedfacf:
    sys.exit(f'ERROR: 预期 64 位小端 Mach-O (0xfeedfacf)，实际为 0x{magic:08x}')

PAGE = 4096
off = 32
changed = False
segments = []

for _ in range(ncmds):
    if off + 8 > len(data):
        sys.exit('ERROR: load command 越界')
    cmd, cmdsize = struct.unpack_from('<II', data, off)
    if cmdsize < 8 or off + cmdsize > len(data):
        sys.exit(f'ERROR: 非法 load command 大小 cmdsize={cmdsize} @ 0x{off:x}')
    if cmd == 0x19:  # LC_SEGMENT_64
        segname = data[off + 8:off + 24].split(b'\0', 1)[0].decode('ascii', 'replace')
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', data, off + 24)
        if vmsize > 0:
            aligned = (vmsize + PAGE - 1) & ~(PAGE - 1)
            if aligned != vmsize:
                struct.pack_into('<Q', data, off + 32, aligned)
                vmsize = aligned
                changed = True
        segments.append((segname, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize

# 二次校验：所有非空段必须 4KiB 对齐且 filesize <= vmsize
for segname, vmaddr, vmsize, fileoff, filesize in segments:
    if vmsize > 0 and (vmsize % PAGE != 0 or filesize > vmsize):
        sys.exit(
            f'ERROR: 段 {segname} 对齐校验失败: vmsize=0x{vmsize:x} filesize=0x{filesize:x}'
        )

if changed:
    tmp_aligned = path + '.aligned'
    with open(tmp_aligned, 'wb') as f:
        f.write(data)
    os.chmod(tmp_aligned, 0o755)
    os.replace(tmp_aligned, path)
    print('[对齐] 已修正 Mach-O 段 vmsize 到 4096 字节页边界')
PY

chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "$OUT"
trap - EXIT
echo "[完成] 已生成 x86_64 idroid-dns: $OUT"
