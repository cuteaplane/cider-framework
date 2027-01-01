#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# run-macos-desktop.sh — Cider Framework 统一 macOS 桌面会话启动入口（Phase A 收敛版）。
#
# 设计原则：
#   1. 基于只读合并 APFS 根（apfsroot -fullroot）叠加 Linux 用户态内核 overlayfs，
#      将 /private 与 /Library 整体建模为可写 Darwin Data 卷，消除零散目录 --bind 与 EROFS 崩溃；
#   2. 对原盘隐私与机密目录（/Users、/Library/Keychains、/private/var/protected/trustd、
#      /private/var/db/dslocal、/private/var/db/mds）使用独立隔离空目录覆盖，绝不暴露宿主机原盘凭据；
#   3. 启动三缓冲 memfd 零拷贝 Wayland 面板（cider-panel-wayland）并运行原版 /sbin/launchd；
#   4. 默认通过 bwrap --unshare-net 保持离线网络隔离；传入 --net 或设置 CIDER_NET=1 时共享宿主机
#      网络命名空间，同步宿主机 DNS 到容器 /etc/resolv.conf，并通过 /usr/libexec/idroid-dns 与
#      configd/mDNSResponder 建立 guest 联网 DNS 桥（发布 en0 service 与 127.0.0.1:53 解析）。
#      说明：普通用户 ICMP ping 依赖宿主机 net.ipv4.ping_group_range 允许当前用户 gid；本脚本不会提权
#      或修改宿主机 sysctl，仅在检测到未放开时输出提示。

set -euo pipefail
umask 077
ulimit -c 0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

FR="${CIDER_FULLROOT:-/tmp/mnt/fullroot}"
ports_build="${CIDER_PORTS_BUILD_DIR:-/tmp/cider-ports-build}"
if [[ -z "${CIDER_PORTS_BUILD_DIR:-}" && ! -x "$ports_build/upstream/cider" && -x "$REPO_ROOT/build/ports/upstream/cider" ]]; then
  ports_build="$REPO_ROOT/build/ports"
fi
CIDER="${CIDER_BIN:-$ports_build/upstream/cider}"
PANEL="${CIDER_PANEL_BIN:-$ports_build/host/linux/panel/cider-panel-wayland}"
STAGE_DIR="${CIDER_STAGE_DIR:-/tmp/cider-m3-ws/stage}"
IDROID_SEED_DIR="${CIDER_IDROID_SEED:-/tmp/cider-m2-launchd/m2daemons/cider-5421086fa5dcecb8/root/System/Library/Caches/idroid}"
REGISTRY_BIN="${CIDER_REGISTRY_BIN:-/tmp/cider-m3-ws/registry-wake.bin}"
PROFILE="${CIDER_PLATFORM_PROFILE:-${CIDER_PROFILE:-}}"
PROFILE_EXPLICIT=0
if [[ -n "$PROFILE" ]]; then PROFILE_EXPLICIT=1; fi
SEED_EXPLICIT=0
if [[ -n "${CIDER_IDROID_SEED:-}" ]]; then SEED_EXPLICIT=1; fi
IDROID_DNS_BIN="${CIDER_IDROID_DNS_BIN:-$REPO_ROOT/build/guest-dns/idroid-dns-x86_64}"
WIDTH="${CIDER_WIDTH:-}"
HEIGHT="${CIDER_HEIGHT:-}"
width_explicit=0
height_explicit=0
if [[ -n "$WIDTH" ]]; then width_explicit=1; fi
if [[ -n "$HEIGHT" ]]; then height_explicit=1; fi
TITLE="${CIDER_TITLE:-Cider macOS Desktop}"
TIMEOUT="${CIDER_TIMEOUT:-}"
HEADLESS="${CIDER_HEADLESS:-0}"
KEEP_SESSION="${CIDER_KEEP_SESSION:-0}"
ENABLE_GPU="${CIDER_GPU:-0}"
ENABLE_GPU_DIRECT="${CIDER_GPU_DIRECT:-0}"
if [[ "$ENABLE_GPU_DIRECT" == "1" ]]; then
  ENABLE_GPU=1
fi
ENABLE_NET="${CIDER_NET:-0}"
gpu_dir="${CIDER_GPU_LINUX_OUT:-/tmp/cider-m3-ws/gpu-linux}"
if [[ -z ${CIDER_GPU_LINUX_OUT:-} && ! -x "$gpu_dir/bin/gpu-host" && -x "$REPO_ROOT/build/gpu-linux/bin/gpu-host" ]]; then
  gpu_dir="$REPO_ROOT/build/gpu-linux"
fi
GPU_HOST="${CIDER_GPU_HOST:-$gpu_dir/bin/gpu-host}"
GPU_BUNDLE="${CIDER_GPU_BUNDLE:-$gpu_dir/reims-graphics.bundle}"
GPU_SURFACE_RAM="${CIDER_GPU_SURFACE_RAM:-512}"
GPU_VERBOSE="${CIDER_GPU_VERBOSE:-0}"
REFRESH_HZ="${CIDER_REFRESH_HZ:-}"
refresh_explicit=0
if [[ -n "$REFRESH_HZ" ]]; then refresh_explicit=1; fi
FPS_FILE="${CIDER_FPS_FILE:-}"
ENABLE_AUDIO="${CIDER_AUDIO:-0}"
AUDIO_BACKEND="${CIDER_AUDIO_BACKEND:-auto}"
HARDWARE="$REPO_ROOT/ports/host/linux/hardware"
hw_args=()
wifi_args=()
wifi=0
wifi_control=0
brightness=0
backlight_socket=""
usb=""
AUDIO_BIN="${CIDER_AUDIO_BIN:-$ports_build/host/linux/audio/cider-audio-linux}"
AUDIO_HAL="${CIDER_AUDIO_HAL:-/tmp/cider-p2f-hal/iDroidAudio.driver}"
if [[ -z "${CIDER_AUDIO_HAL:-}" && ! -d "$AUDIO_HAL" && -d "$REPO_ROOT/build/hal/iDroidAudio.driver" ]]; then
  AUDIO_HAL="$REPO_ROOT/build/hal/iDroidAudio.driver"
fi
ENABLE_BATTERY="${CIDER_BATTERY:-0}"
BATTERY_SCRIPT="$REPO_ROOT/scripts/cider-battery.py"
STATE_DIR="${CIDER_STATE_DIR:-$STAGE_DIR/state}"
FRESH=0
DIRECT_3K60=0

while (($#)); do
  case "$1" in
    --state-dir)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --state-dir 需要目录参数" >&2; exit 2; }
      STATE_DIR="$2"
      shift 2
      ;;
    --state-dir=*)
      STATE_DIR="${1#*=}"
      [[ -n "$STATE_DIR" ]] || { echo "ERROR: --state-dir 需要目录参数" >&2; exit 2; }
      shift
      ;;
    --refresh-hz)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --refresh-hz 需要刷新率数值参数" >&2; exit 2; }
      REFRESH_HZ="$2"
      refresh_explicit=1
      shift 2
      ;;
    --refresh-hz=*)
      REFRESH_HZ="${1#*=}"
      [[ -n "$REFRESH_HZ" ]] || { echo "ERROR: --refresh-hz 需要刷新率数值参数" >&2; exit 2; }
      refresh_explicit=1
      shift
      ;;
    --fresh) FRESH=1; shift ;;
    --gpu) ENABLE_GPU=1; shift ;;
    --gpu-direct) ENABLE_GPU=1; ENABLE_GPU_DIRECT=1; shift ;;
    --3k60) DIRECT_3K60=1; shift ;;
    --audio) ENABLE_AUDIO=1; shift ;;
    --wifi) wifi=1; shift ;;
    --wifi-control) wifi=1; wifi_control=1; hw_args+=(--wifi-control); shift ;;
    --usb-enumerate) hw_args+=(--usb-enumerate); shift ;;
    --bluetooth) hw_args+=(--bluetooth); shift ;;
    --brightness) brightness=1; hw_args+=(--brightness); shift ;;
    --list-usb) exec python3 -B "$HARDWARE/service.py" --list-usb ;;
    --usb)
      [[ -z "$usb" && ${2:-} =~ ^[0-9]{3}:[0-9]{3}:[0-9]{1,3}$ ]] || {
        echo "ERROR: --usb 需要一个 BUS:DEVICE:INTERFACE，见 --list-usb" >&2; exit 2
      }
      usb="$2"; hw_args+=(--usb "$usb"); shift 2 ;;
    --battery) ENABLE_BATTERY=1; shift ;;
    --profile)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --profile 需要 Intel profile 预设参数" >&2; exit 2; }
      PROFILE="$2"
      PROFILE_EXPLICIT=1
      shift 2
      ;;
    --profile=*)
      PROFILE="${1#*=}"
      [[ -n "$PROFILE" ]] || { echo "ERROR: --profile 需要 Intel profile 预设参数" >&2; exit 2; }
      PROFILE_EXPLICIT=1
      shift
      ;;
    --seed)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: --seed 需要 idroid 种子目录参数" >&2; exit 2; }
      IDROID_SEED_DIR="$2"
      SEED_EXPLICIT=1
      shift 2
      ;;
    --seed=*)
      IDROID_SEED_DIR="${1#*=}"
      [[ -n "$IDROID_SEED_DIR" ]] || { echo "ERROR: --seed 需要 idroid 种子目录参数" >&2; exit 2; }
      SEED_EXPLICIT=1
      shift
      ;;
    --net) ENABLE_NET=1; shift ;;
    -h|--help)
      echo "用法: $0 [--state-dir 目录] [--fresh] [--gpu] [--gpu-direct] [--3k60] [--refresh-hz HZ] [--audio] [--battery] [--profile 预设] [--seed 目录] [--net]"
      echo "状态目录默认由 CIDER_STATE_DIR 指定，否则为 CIDER_STAGE_DIR/state。"
      echo "--fresh 清除该目录内由本脚本管理的持久状态。"
      echo "--gpu   启用桌面 Linux Vulkan 1.4 硬件 GPU 加速（等价于 CIDER_GPU=1）。"
      echo "--gpu-direct 启用 GPU 加速并由 gpu-host 直接打开 Wayland/Vulkan 窗口（不启动 cider-panel-wayland；等价于 CIDER_GPU=1 CIDER_GPU_DIRECT=1）。"
      echo "--3k60  一键 3K 60 直出验收入口：等价于 --gpu-direct 且默认 2880x1800、刷新率目标 60 Hz（不保证实测帧率）。"
      echo "        CIDER_WIDTH/CIDER_HEIGHT（如 3072x1920）与 --refresh-hz/CIDER_REFRESH_HZ 可覆盖预设；"
      echo "        CIDER_FPS_FILE 指定实时上屏 FPS 文件，未指定时写入本次会话日志 fps.txt。"
      echo "--audio 启用 x86_64 iDroidAudio HAL（CIDER_AUDIO_HAL）与 Linux 音频端（CIDER_AUDIO_BIN）；仅本次会话挂载到 /Library/Audio/Plug-Ins/HAL（等价于 CIDER_AUDIO=1）。"
      echo "        CIDER_AUDIO_BACKEND 选择 auto、pipewire、pipewire-cli、alsa 或 alsa-cli，CIDER_PIPEWIRE_TARGET / CIDER_ALSA_DEVICE 指定输出。"
      echo "--wifi  配合 --net 同步 NetworkManager 的连接与扫描结果。"
      echo "--wifi-control  配合 --net 允许在系统设置中开关宿主 Wi-Fi 并切换已保存网络。"
      echo "--usb-enumerate  仅将本次启动时的 USB 设备信息发布到 IORegistry。"
      echo "--bluetooth 允许客体列出、连接与断开 BlueZ 已配对设备。"
      echo "--brightness 允许客体调节 Linux 背光，CIDER_BACKLIGHT 可指定设备名。"
      echo "--list-usb 列出 USB 接口。--usb BUS:DEVICE:INTERFACE 独占一个未被占用的接口，允许读写。"
      echo "        在 macOS 终端运行 /CiderHardware/cider-hw 查看可用命令。"
      echo "--battery 启用 Intel 电池桥（需配套含 AppleSmartBattery 的 Intel registry；等价于 CIDER_BATTERY=1）。"
      echo "        未显式指定 --seed 时会调用 fwprep prepare-session -battery 生成匹配的 identity/platform/registry.bin。"
      echo "--profile <预设> 选择 Intel PlatformInfo 预设（default 或 MacBookPro16,2 等，等价于 CIDER_PLATFORM_PROFILE）；"
      echo "        未显式指定 --seed 时经 fwprep prepare-session 生成一致的 identity/platform/registry.bin 并部署到本次桌面。"
      echo "--seed <目录> 显式指定外部 idroid 种子目录（含 identity/platform/registry.bin；等价于 CIDER_IDROID_SEED）；"
      echo "        显式种子优先，不再被旧 registry-wake.bin 覆盖其配套 registry.bin。"
      echo "--net   启用宿主机网络共享、通告 DNS 同步及 idroid-dns 联网 DNS 桥（等价于 CIDER_NET=1；默认保持离线隔离）。"
      echo "        提示：普通用户 ICMP ping 需宿主机 net.ipv4.ping_group_range 包含当前用户 gid。"
      exit 0
      ;;
    *) echo "ERROR: 未知参数: $1" >&2; exit 2 ;;
  esac
done

if ((wifi)) && [[ "$ENABLE_NET" != 1 ]]; then
  echo "ERROR: --wifi 需要显式指定 --net 或 CIDER_NET=1" >&2; exit 2
fi
if [[ "$ENABLE_AUDIO" == 1 ]]; then
  case "$AUDIO_BACKEND" in
    auto|pipewire|pipewire-cli|alsa|alsa-cli) ;;
    *) echo "ERROR: 不支持的 CIDER_AUDIO_BACKEND=$AUDIO_BACKEND" >&2; exit 2 ;;
  esac
fi
if [[ "$DIRECT_3K60" == "1" ]]; then
  ENABLE_GPU=1
  ENABLE_GPU_DIRECT=1
  [[ "$width_explicit" == "1" ]] || WIDTH=2880
  [[ "$height_explicit" == "1" ]] || HEIGHT=1800
  [[ "$refresh_explicit" == "1" ]] || REFRESH_HZ=60
fi
if [[ -z "$WIDTH" ]]; then WIDTH=1440; fi
if [[ -z "$HEIGHT" ]]; then HEIGHT=900; fi

# The configured resolution is the guest desktop's logical size. On a HiDPI
# host the guest renders at a scaled backing (e.g. 1440x900 -> 2880x1800) and
# macOS picks the matching Retina/HiDPI display mode via the reported PPI.
UI_SCALE="${CIDER_UI_SCALE:-1}"
UI_HIDPI="${CIDER_UI_HIDPI:-0}"
case "$UI_SCALE" in
  1|2|3|4) ;;
  *) echo "ERROR: CIDER_UI_SCALE 必须为 1 至 4: $UI_SCALE" >&2; exit 2 ;;
esac
case "$UI_HIDPI" in
  0|1) ;;
  *) echo "ERROR: CIDER_UI_HIDPI 必须为 0 或 1: $UI_HIDPI" >&2; exit 2 ;;
esac
PANEL_WIDTH=$((WIDTH * UI_SCALE))
PANEL_HEIGHT=$((HEIGHT * UI_SCALE))
if ((PANEL_WIDTH > 4096 || PANEL_HEIGHT > 4096)); then
  UI_SCALE=1
  PANEL_WIDTH=$WIDTH
  PANEL_HEIGHT=$HEIGHT
fi
if [[ "$UI_HIDPI" == "1" ]]; then PANEL_PPI=280; else PANEL_PPI=140; fi

# The guest EDID carries one detailed timing whose pixel clock is a 16-bit
# 10 kHz value (655.35 MHz max) and the guest CVT formula uses fixed blanking.
# A 3K backing at 120 Hz exceeds that (e.g. 2880x1800 -> 736 MHz), leaving
# the guest EDID empty.  Keep invalid user values verbatim so the runner can
# reject them, and fall back to 60 Hz (or 30 Hz for very large modes) when a
# valid request cannot be encoded.
GUEST_REFRESH_HZ="$REFRESH_HZ"
if [[ "$REFRESH_HZ" =~ ^[0-9]{1,3}$ ]] && (( REFRESH_HZ >= 15 && REFRESH_HZ <= 240 )); then
  edid_max_clock=$((65535 * 10000))
  if (( (PANEL_WIDTH + 464) * (PANEL_HEIGHT + 34) * REFRESH_HZ > edid_max_clock )); then
    if (( (PANEL_WIDTH + 464) * (PANEL_HEIGHT + 34) * 60 <= edid_max_clock )); then
      GUEST_REFRESH_HZ=60
    else
      GUEST_REFRESH_HZ=30
    fi
    echo "WARNING: ${PANEL_WIDTH}x${PANEL_HEIGHT} 的客体 EDID 不支持 ${REFRESH_HZ} Hz，刷新率调整为 ${GUEST_REFRESH_HZ} Hz" >&2
  fi
fi

[[ -d "$FR/System" && -e "$FR/System/Library/dyld" ]] || {
  echo "ERROR: 需要已挂载的只读合并根 CIDER_FULLROOT=$FR" >&2
  exit 2
}
[[ -x "$CIDER" ]] || { echo "ERROR: 找不到可执行 cider 二进制: $CIDER" >&2; exit 2; }
if [[ "$HEADLESS" != "1" && "$ENABLE_GPU_DIRECT" != "1" && ! -x "$PANEL" ]]; then
  echo "ERROR: 找不到可执行 Wayland 面板: $PANEL" >&2
  exit 2
fi
if [[ "$ENABLE_GPU" == "1" ]]; then
  [[ -x "$GPU_HOST" ]] || { echo "ERROR: 找不到可执行 gpu-host: $GPU_HOST" >&2; exit 2; }
  [[ -f "$GPU_BUNDLE/Contents/MacOS/reims-graphics" ]] || {
    echo "ERROR: 找不到 x86_64 reims-graphics.bundle: $GPU_BUNDLE" >&2
    exit 2
  }
fi
if [[ "$ENABLE_AUDIO" == "1" ]]; then
  [[ -x "$AUDIO_BIN" ]] || {
    echo "ERROR: --audio 找不到可执行的 cider-audio-linux: $AUDIO_BIN（可设置 CIDER_AUDIO_BIN）" >&2
    exit 2
  }
  audio_hal_info="$(python3 - "$FR" <<'PY'
import os, sys

fr = os.path.abspath(sys.argv[1])
root = os.path.realpath(fr)
cur = fr
for part in ("Library", "Audio", "Plug-Ins"):
    cur = os.path.join(cur, part)
    if os.path.islink(cur):
        target = os.path.realpath(cur)
        if target == root or not target.startswith(root + os.sep):
            sys.exit(f"ERROR: --audio 拒绝越界符号链接: {cur} -> {target}")
        if not os.path.isdir(target):
            sys.exit(f"ERROR: --audio 路径符号链接不是目录: {cur} -> {target}")
        cur = target
    elif os.path.lexists(cur):
        if not os.path.isdir(cur):
            sys.exit(f"ERROR: --audio 路径不是目录: {cur}")
    else:
        sys.exit(f"ERROR: --audio CIDER_FULLROOT 缺少 /Library/Audio/Plug-Ins: {cur}")

hal = os.path.join(cur, "HAL")
if os.path.islink(hal):
    target = os.path.realpath(hal)
    sys.exit(f"ERROR: --audio 拒绝使用符号链接 HAL 目录: {hal} -> {target}")
if os.path.lexists(hal):
    if not os.path.isdir(hal):
        sys.exit(f"ERROR: --audio HAL 路径不是目录: {hal}")
    print("present\t" + hal)
else:
    print("missing\t" + cur)
PY
)" || exit 2
  AUDIO_HAL_MODE="${audio_hal_info%%$'\t'*}"
  AUDIO_HAL_LOWER="${audio_hal_info#*$'\t'}"
  python3 - "$AUDIO_HAL" <<'PY' || exit 2
import os, plistlib, struct, sys

bundle = sys.argv[1]
exe = os.path.join(bundle, 'Contents', 'MacOS', 'iDroidAudio')
info = os.path.join(bundle, 'Contents', 'Info.plist')
if not os.path.isdir(bundle):
    sys.exit(f'ERROR: --audio 需要有效的 x86_64 iDroidAudio.driver 目录（CIDER_AUDIO_HAL={bundle}）')
if not os.path.isfile(exe):
    sys.exit(f'ERROR: iDroidAudio.driver 缺少可执行文件: {exe}')
if not os.path.isfile(info):
    sys.exit(f'ERROR: iDroidAudio.driver 缺少 Info.plist: {info}')
try:
    with open(info, 'rb') as f:
        plist = plistlib.load(f)
except Exception as exc:
    sys.exit(f'ERROR: iDroidAudio.driver 的 Info.plist 无法解析: {exc}')
if plist.get('CFBundleExecutable') != 'iDroidAudio':
    sys.exit(f"ERROR: iDroidAudio.driver 的 CFBundleExecutable 必须为 iDroidAudio（实际 {plist.get('CFBundleExecutable')!r}）")
try:
    with open(exe, 'rb') as f:
        head = f.read(4096)
except OSError as exc:
    sys.exit(f'ERROR: 无法读取 iDroidAudio.driver 可执行文件: {exc}')

CPU_TYPE_X86_64 = 0x01000007

def has_x86_64_macho(data):
    if data[:4] == b'\xcf\xfa\xed\xfe':  # MH_MAGIC_64（小端文件头）
        return len(data) >= 8 and struct.unpack_from('<I', data, 4)[0] == CPU_TYPE_X86_64
    if data[:4] in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):  # 通用 fat Mach-O
        endian = '>' if data[:4] == b'\xca\xfe\xba\xbe' else '<'
        if len(data) < 8:
            return False
        count = struct.unpack_from(endian + 'I', data, 4)[0]
        if count == 0 or len(data) < 8 + 20 * count:
            return False
        return any(struct.unpack_from(endian + 'I', data, 8 + 20 * i)[0] == CPU_TYPE_X86_64
                   for i in range(count))
    return False

if not has_x86_64_macho(head):
    sys.exit(f'ERROR: iDroidAudio.driver 可执行文件不是 x86_64 Mach-O: {exe}')
PY
fi
if [[ "$ENABLE_BATTERY" == "1" ]]; then
  [[ -f "$BATTERY_SCRIPT" ]] || {
    echo "ERROR: --battery 需要电池桥脚本: $BATTERY_SCRIPT" >&2
    exit 2
  }
fi
if [[ "$ENABLE_NET" == "1" && ! -x "$IDROID_DNS_BIN" ]]; then
  if [[ -x "$SCRIPT_DIR/build-idroid-dns-x86_64.sh" ]]; then
    "$SCRIPT_DIR/build-idroid-dns-x86_64.sh" -o "$IDROID_DNS_BIN"
  fi
  [[ -x "$IDROID_DNS_BIN" ]] || {
    echo "ERROR: --net 模式需要可执行的 x86_64 idroid-dns 二进制: $IDROID_DNS_BIN（请设置 CIDER_IDROID_DNS_BIN 或手动运行 scripts/build-idroid-dns-x86_64.sh）" >&2
    exit 2
  }
fi

mkdir -p "$STAGE_DIR/base"
exec 9>"$STAGE_DIR/.boot.lock"
flock -n 9 || { echo "ERROR: 另一个 Cider 桌面会话正在运行" >&2; exit 75; }

mkdir -p "$STATE_DIR"
STATE_DIR="$(cd "$STATE_DIR" && pwd -P)"
exec 8>"$STATE_DIR/.cider-desktop.lock"
flock -n 8 || { echo "ERROR: 此状态目录已被其他 Cider 会话使用: $STATE_DIR" >&2; exit 75; }

# 只管理专用子目录；拒绝删除或使用未标记的现有目录。
O="$STATE_DIR/cider-desktop-data"
if [[ -L "$O" || ( -e "$O" && ! -d "$O" ) ]]; then
  echo "ERROR: 状态数据路径不是普通目录: $O" >&2
  exit 2
fi
if [[ -d "$O" && ( ! -f "$O/.cider-managed" || -L "$O/.cider-managed" ) ]]; then
  echo "ERROR: 拒绝使用未标记的状态目录: $O" >&2
  exit 2
fi
if [[ "$FRESH" == 1 && -d "$O" ]]; then
  # 不跨越状态目录内的挂载点，即使它是同一文件系统的 bind mount。
  python3 - "$O" <<'PY'
import os, re, sys
root = os.path.realpath(sys.argv[1])
with open('/proc/self/mountinfo', encoding='utf-8') as mounts:
    for line in mounts:
        mountpoint = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), line.split()[4])
        if os.path.commonpath((root, mountpoint)) == root:
            sys.exit(f'ERROR: 状态目录包含挂载点，拒绝清理: {mountpoint}')
PY
  chmod -R u+rwx "$O" 2>/dev/null || true
  rm -rf -- "$O"
fi
if [[ ! -d "$O" ]]; then
  mkdir -- "$O"
  : > "$O/.cider-managed"
fi

S="$(mktemp -d "$STAGE_DIR/base/cider-desktop-XXXXXX")"
R="$S/root"
L="$S/logs"
mkdir -p "$R" "$L" "$S/sockets"
if [[ "$DIRECT_3K60" == "1" && -z "$FPS_FILE" ]]; then
  FPS_FILE="$L/fps.txt"
fi
if [[ -n "$FPS_FILE" ]]; then
  export CIDER_FPS_FILE="$FPS_FILE"
fi
echo "session=$S"
echo "state=$STATE_DIR"
if [[ "$ENABLE_GPU_DIRECT" == "1" ]]; then
  echo "gpu_direct=${WIDTH}x${HEIGHT}"
  if [[ -n "$GUEST_REFRESH_HZ" ]]; then
    echo "refresh_target_hz=$GUEST_REFRESH_HZ"
  fi
  if [[ -n "$FPS_FILE" ]]; then
    echo "fps_file=$FPS_FILE"
  fi
fi
if [[ "$ENABLE_NET" == "1" ]]; then
  echo "net=host"
  echo "dns_bridge=idroid-dns"
  # 提示：普通用户 ICMP ping 依赖宿主机 net.ipv4.ping_group_range 覆盖当前用户 gid；
  # 本脚本绝不提权，也不修改宿主机 sysctl，仅在检测到未放开时给出提示。
  if [[ -r /proc/sys/net/ipv4/ping_group_range ]]; then
    ping_range="$(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || true)"
    read -r ping_lo ping_hi <<<"$ping_range" || true
    ping_ok=0
    if [[ "${ping_lo:-}" =~ ^[0-9]+$ && "${ping_hi:-}" =~ ^[0-9]+$ ]]; then
      user_gids="$(id -G 2>/dev/null || id -g)"
      for gid in $user_gids; do
        if [[ "$gid" =~ ^[0-9]+$ && "$gid" -ge "$ping_lo" && "$gid" -le "$ping_hi" ]]; then
          ping_ok=1
          break
        fi
      done
    fi
    if [[ "$ping_ok" != "1" ]]; then
      echo "NOTE: 宿主机 net.ipv4.ping_group_range=${ping_range:-unknown} 未包含当前用户 gid，macOS 内普通用户 ICMP ping 可能权限不足；如需启用请在宿主机自行配置 sysctl net.ipv4.ping_group_range='0 2147483647'（本脚本不修改 sysctl）。" >&2
    fi
  fi
fi

panel_pid=""
gpu_pid=""
audio_pid=""
battery_pid=""
hw_pid=""
cleanup() {
  if [[ -n "$hw_pid" ]]; then
    kill "$hw_pid" 2>/dev/null || true
    wait "$hw_pid" 2>/dev/null || true
  fi
  if [[ -n "$panel_pid" ]]; then
    kill "$panel_pid" 2>/dev/null || true
    wait "$panel_pid" 2>/dev/null || true
  fi
  if [[ -n "$gpu_pid" ]]; then
    kill "$gpu_pid" 2>/dev/null || true
    wait "$gpu_pid" 2>/dev/null || true
  fi
  if [[ -n "$audio_pid" ]]; then
    kill "$audio_pid" 2>/dev/null || true
    wait "$audio_pid" 2>/dev/null || true
  fi
  if [[ -n "$battery_pid" ]]; then
    kill "$battery_pid" 2>/dev/null || true
    wait "$battery_pid" 2>/dev/null || true
  fi
  if [[ "$KEEP_SESSION" != "1" && -d "$S" ]]; then
    rm -rf -- "$S"
  fi
}
trap cleanup EXIT

# 清理 overlay 的临时数据，避免旧锁、PID 和 socket 跨会话残留。
# 只处理指定路径；不穿过符号链接或挂载点，并先恢复删除所需的权限。
python3 - "$O" <<'PY'
import os, re, shutil, stat, sys
root = sys.argv[1]
targets = [f'{layer}.work' for layer in ('private', 'Library', 'sys-caches', 'sys-xpc', 'usr-libexec', 'ld')]
targets += ['private.upper/tmp', 'private.upper/var/run']
with open('/proc/self/mountinfo', encoding='utf-8') as mounts:
    mountpoints = [re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), line.split()[4]) for line in mounts]
for rel in targets:
    parts = rel.split('/')
    parent = root
    for part in parts[:-1]:
        parent = os.path.join(parent, part)
        if os.path.islink(parent):
            sys.exit(f'ERROR: 临时目录的上级是符号链接: {parent}')
        if not os.path.exists(parent):
            break
        if not os.path.isdir(parent):
            sys.exit(f'ERROR: 临时目录的上级不是目录: {parent}')
    else:
        path = os.path.join(root, rel)
        if not os.path.lexists(path):
            continue
        if os.path.islink(path):
            os.unlink(path)
            continue
        if any(os.path.commonpath((path, mountpoint)) == path for mountpoint in mountpoints):
            sys.exit(f'ERROR: 临时目录包含挂载点，拒绝清理: {path}')
        if os.path.isdir(path):
            os.chmod(path, os.stat(path, follow_symlinks=False).st_mode | stat.S_IRWXU, follow_symlinks=False)
            for current, dirs, files in os.walk(path, topdown=True, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
                os.chmod(current, os.stat(current, follow_symlinks=False).st_mode | stat.S_IRWXU, follow_symlinks=False)
                for name in dirs + files:
                    child = os.path.join(current, name)
                    if not os.path.islink(child):
                        os.chmod(child, os.stat(child, follow_symlinks=False).st_mode | stat.S_IRWXU, follow_symlinks=False)
            shutil.rmtree(path)
        else:
            os.unlink(path)
PY

# upper 保持持久化；overlayfs 的 work 必须在同一文件系统且每次为空。
for layer in private Library sys-caches sys-xpc sys-preboot; do
  [[ ! -L "$O/$layer.upper" ]] || { echo "ERROR: upper 目录不能是符号链接: $O/$layer.upper" >&2; exit 2; }
  mkdir -p "$O/$layer.upper" "$O/$layer.work"
done
[[ ! -L "$O/ld.upper" ]] || { echo "ERROR: upper 目录不能是符号链接: $O/ld.upper" >&2; exit 2; }
mkdir -p "$O/ld.upper" "$O/ld.work"
chmod 0755 "$O/ld.upper"
if [[ "$ENABLE_NET" == "1" ]]; then
  # --net 模式：为 /usr/libexec（注入 idroid-dns）准备独立 overlay 层。
  [[ ! -L "$O/usr-libexec.upper" ]] || { echo "ERROR: upper 目录不能是符号链接: $O/usr-libexec.upper" >&2; exit 2; }
  mkdir -p "$O/usr-libexec.upper" "$O/usr-libexec.work"
  chmod 0755 "$O/usr-libexec.upper"
  cp -f "$IDROID_DNS_BIN" "$O/usr-libexec.upper/idroid-dns"
  chmod 0755 "$O/usr-libexec.upper/idroid-dns"
fi

# 隐私与运行时隔离目录（覆盖在 overlay 之上，绝不透传原盘用户数据与密钥）
mkdir -p \
  "$O/iso-Users/darwin"/{Desktop,Documents,Downloads,Library/Preferences,Library/Caches} \
  "$O/iso-Users/Shared" \
  "$O/iso-Keychains" \
  "$O/iso-trustd" \
  "$O/iso-mds" \
  "$O/iso-dslocal/nodes/Default/users" \
  "$O/iso-dslocal/nodes/Default/groups" \
  "$O/iso-fseventsd"
chmod 0755 "$O/iso-Keychains" "$O/iso-trustd" "$O/iso-fseventsd" "$O/iso-Users"
chmod 1777 "$O/iso-mds" "$O/iso-Users/Shared"
chmod 0777 "$O/iso-Users/darwin"

# 仅复制原盘系统账户（uid < 500）与全部系统组，排除真实用户
python3 - "$FR/private/var/db/dslocal/nodes/Default" "$O/iso-dslocal/nodes/Default" <<'PY'
import glob, os, plistlib, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
for kind in ('users', 'groups'):
    os.makedirs(os.path.join(dst, kind), exist_ok=True)
    for f in glob.glob(os.path.join(src, kind, '*.plist')):
        try:
            d = plistlib.load(open(f, 'rb'))
        except Exception:
            continue
        if kind == 'users':
            uid_vals = d.get('uid') or ['999']
            try:
                if int(uid_vals[0]) >= 500:
                    continue
            except Exception:
                continue
        target = os.path.join(dst, kind, os.path.basename(f))
        if not os.path.exists(target):
            shutil.copy2(f, target)
PY

# 预置 Cider 身份与 IORegistry 镜像（如提供）。
find_fwprep_bin() {
  local cand
  for cand in \
    "${CIDER_FWPREP_BIN:-}" \
    "$REPO_ROOT/build/host/fwprep" \
    "$REPO_ROOT/build/m2-ports-clang/host/fwprep" \
    "$REPO_ROOT/build/m2-ports-gcc/host/fwprep"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

# 读取并校验 fwprep 生成的 identity/platform/registry.bin 是否属于同一 Intel profile，
# 并确认 --battery 所需的 AppleSmartBattery/IOPMPowerSource 节点真实存在。
validate_idroid_artifacts() {
  local src="$1" expected_profile="$2" battery_required="$3" require_platform="$4"
  python3 - "$src" "$expected_profile" "$battery_required" "$require_platform" <<'PY' || exit 2
import os, sys

src, expected_profile, battery_flag, require_platform_flag = sys.argv[1:5]
battery_required = battery_flag == "1"
require_platform = require_platform_flag == "1"

def fail(message):
    sys.exit("ERROR: " + message)

def read_kv(path):
    values = {}
    with open(path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values

def parse_registry(data):
    if len(data) < 4 or data[:4] != b"\xd3\x00\x00\x00":
        raise ValueError("invalid registry signature")
    end = len(data)
    pos = 4

    def take(n):
        nonlocal pos
        if n < 0 or pos + n > end:
            raise ValueError("truncated registry")
        chunk = data[pos:pos + n]
        pos += n
        return chunk

    def value(depth):
        if depth > 128:
            raise ValueError("registry is nested too deeply")
        tag = int.from_bytes(take(4), "little") & 0x7FFFFFFF
        kind = tag & 0x7F000000
        count = tag & 0x00FFFFFF
        if kind in (0x09000000, 0x08000000, 0x0A000000):
            raw = take((count + 3) & ~3)
            if kind == 0x0A000000:
                return bytes(raw[:count])
            if kind == 0x08000000:
                if count == 0 or raw[count - 1] != 0:
                    raise ValueError("invalid registry symbol")
                count -= 1
            return raw[:count].decode("utf-8", "replace")
        if kind == 0x04000000:
            return int.from_bytes(take(8), "little")
        if kind == 0x0B000000:
            if count > 1:
                raise ValueError("invalid registry bool")
            return count == 1
        if kind in (0x01000000, 0x02000000):
            items = count * 2 if kind == 0x01000000 else count
            if items > end - pos:
                raise ValueError("truncated registry collection")
            parsed = [value(depth + 1) for _ in range(items)]
            if kind == 0x02000000:
                return parsed
            out = {}
            for i in range(0, len(parsed), 2):
                if isinstance(parsed[i], str):
                    out[parsed[i]] = parsed[i + 1]
            return out
        raise ValueError("invalid registry tag")

    root = value(0)
    if pos != end:
        raise ValueError("trailing registry bytes")
    return root

def prop_str(props, key):
    v = props.get(key)
    if isinstance(v, str):
        return v
    if isinstance(v, bytes):
        return v.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return ""

def prop_byte(props, key):
    v = props.get(key)
    if isinstance(v, bytes) and v:
        return v[0]
    if isinstance(v, int):
        return v
    return None

identity_path = os.path.join(src, "identity")
platform_path = os.path.join(src, "platform")
registry_path = os.path.join(src, "registry.bin")

if not os.path.isfile(identity_path):
    fail(f"idroid 种子缺少 identity 文件: {identity_path}")
if not os.path.isfile(registry_path):
    fail(f"idroid 种子缺少 registry.bin: {registry_path}")
if require_platform and not os.path.isfile(platform_path):
    fail(f"Intel profile 需要 platform 文件: {platform_path}")

identity = read_kv(identity_path)
if not identity.get("machine"):
    fail(f"identity 缺少 machine: {identity_path}")
platform = read_kv(platform_path) if os.path.isfile(platform_path) else None
if platform is not None:
    if not platform.get("model") or not platform.get("board_id"):
        fail(f"platform 缺少 model/board_id: {platform_path}")
    if identity.get("machine") != platform["model"]:
        fail(f"identity machine {identity.get('machine')!r} 与 platform model {platform['model']!r} 不一致")
    if identity.get("board") and identity["board"] != platform["model"]:
        fail(f"identity board {identity['board']!r} 与 platform model {platform['model']!r} 不一致")
    if identity.get("board_id") and identity["board_id"] != platform["board_id"]:
        fail(f"identity board_id 与 platform board_id 不一致")
    for key in ("product_name", "target_type", "system_type"):
        if identity.get(key) and platform.get(key) and identity[key] != platform[key]:
            fail(f"identity {key} 与 platform 不一致")
    if expected_profile:
        want_model = "MacBookPro16,2" if expected_profile == "default" else expected_profile
        if platform["model"] != want_model:
            fail(f"请求的 Intel profile {expected_profile!r} 对应 {want_model!r}，但种子 platform 是 {platform['model']!r}")
        if want_model == "MacBookPro16,2" and platform["board_id"] != "Mac-5F9802EFE386AA28":
            fail(f"预设 MacBookPro16,2 的 board_id 应为 Mac-5F9802EFE386AA28，得到 {platform['board_id']!r}")
elif expected_profile:
    fail(f"请求 Intel profile {expected_profile!r} 需要 platform 文件: {platform_path}")

try:
    with open(registry_path, "rb") as f:
        root = parse_registry(f.read())
except Exception as exc:
    fail(f"无法解析 registry.bin ({registry_path}): {exc}")

platform_props = []
has_battery = False
saw_arm = False

def walk(node):
    global has_battery, saw_arm
    if not isinstance(node, dict):
        return
    cls = node.get("class")
    if cls == "AppleARMPE":
        saw_arm = True
    if cls == "IOPlatformExpertDevice":
        props = node.get("props")
        if isinstance(props, dict):
            platform_props.append(props)
    if cls == "AppleSmartBattery":
        has_battery = True
    chain = node.get("chain")
    if isinstance(chain, list) and "IOPMPowerSource" in chain:
        has_battery = True
    children = node.get("children")
    if isinstance(children, list):
        for child in children:
            walk(child)

walk(root)
if saw_arm:
    fail(f"registry.bin 是 Apple Silicon (AppleARMPE) registry，桌面需要 Intel registry: {registry_path}")
if not platform_props:
    fail(f"registry.bin 缺少 IOPlatformExpertDevice，无法确认 Intel profile: {registry_path}")
if len(platform_props) != 1:
    fail(f"registry.bin 有 {len(platform_props)} 个 IOPlatformExpertDevice，Want 1: {registry_path}")
reg_props = platform_props[0]
reg_model = prop_str(reg_props, "model")
reg_board = prop_str(reg_props, "board-id")
if not reg_model or not reg_board:
    fail(f"registry.bin IOPlatformExpertDevice 缺少 model/board-id: {registry_path}")
if platform is not None:
    if reg_model != platform["model"] or reg_board != platform["board_id"]:
        fail(f"registry.bin profile ({reg_model}/{reg_board}) 与 platform ({platform['model']}/{platform['board_id']}) 不一致")
    reg_product = prop_str(reg_props, "product_name") or reg_model
    if reg_product != (platform.get("product_name") or platform["model"]):
        fail("registry.bin product_name 与 platform 不一致")
    reg_target = prop_str(reg_props, "target-type") or "Mac"
    if reg_target != (platform.get("target_type") or "Mac"):
        fail("registry.bin target-type 与 platform 不一致")
    reg_sys = prop_byte(reg_props, "system-type")
    if platform.get("system_type") and reg_sys is not None and str(reg_sys) != platform["system_type"]:
        fail("registry.bin system-type 与 platform 不一致")
else:
    if reg_model != identity["machine"]:
        fail(f"registry.bin model {reg_model!r} 与 identity machine {identity['machine']!r} 不一致")
    if identity.get("board_id") and reg_board != identity["board_id"]:
        fail("registry.bin board-id 与 identity board_id 不一致")
if battery_required and not has_battery:
    fail(f"--battery 需要含 AppleSmartBattery/IOPMPowerSource 的 Intel registry.bin: {registry_path}（可用 fwprep prepare-session -battery 或 restore-dev-env.sh --battery 生成）")
PY
}

deploy_idroid_artifacts() {
  local src="$1" dst="$O/sys-caches.upper/idroid"
  mkdir -p "$dst"
  local f
  for f in identity platform registry.bin registry.version; do
    if [[ -f "$src/$f" ]]; then
      cp -f "$src/$f" "$dst/$f.tmp.$$"
      chmod 0644 "$dst/$f.tmp.$$"
      mv -f "$dst/$f.tmp.$$" "$dst/$f"
    else
      rm -f "$dst/$f"
    fi
  done
}

generate_idroid_artifacts() {
  local dest="$1" fwprep_bin tmp_sess idroid_src
  if ! fwprep_bin="$(find_fwprep_bin)"; then
    if [[ -x "$REPO_ROOT/tools/fwprep/with-apfs.sh" ]] && command -v go >/dev/null 2>&1; then
      fwprep_bin="$REPO_ROOT/build/host/fwprep"
      mkdir -p "$(dirname "$fwprep_bin")"
      (cd "$REPO_ROOT/tools/fwprep" && ./with-apfs.sh build -o "$fwprep_bin" .) >&2 || {
        echo "ERROR: 无法编译 fwprep 来生成 Intel profile registry" >&2
        exit 2
      }
    else
      echo "ERROR: 需要 fwprep 生成 Intel profile/电池 registry，但未找到 fwprep 或 Go 工具链（可设置 CIDER_FWPREP_BIN）" >&2
      exit 2
    fi
  fi
  tmp_sess="$(mktemp -d "$S/idroid-gen-XXXXXX")"
  chmod 0700 "$tmp_sess"
  mkdir -p "$tmp_sess/root/System/Library/CoreServices" "$tmp_sess/root/System/Library/Kernels"
  if [[ -f "$FR/System/Library/CoreServices/SystemVersion.plist" ]]; then
    ln -s "$FR/System/Library/CoreServices/SystemVersion.plist" "$tmp_sess/root/System/Library/CoreServices/SystemVersion.plist"
  fi
  if [[ -f "$FR/System/Library/Kernels/kernel" ]]; then
    ln -s "$FR/System/Library/Kernels/kernel" "$tmp_sess/root/System/Library/Kernels/kernel"
  fi
  local -a gen_args=(prepare-session -root "$FR" -session-dir "$tmp_sess")
  if [[ -n "$PROFILE" ]]; then
    gen_args+=(-platform-preset "$PROFILE")
  fi
  if [[ "$ENABLE_BATTERY" == "1" ]]; then
    gen_args+=(-battery)
  fi
  if ! "$fwprep_bin" "${gen_args[@]}" >/dev/null; then
    echo "ERROR: fwprep prepare-session 生成 Intel profile registry 失败" >&2
    exit 2
  fi
  idroid_src="$tmp_sess/root/System/Library/Caches/idroid"
  for f in identity platform registry.bin registry.version; do
    if [[ ! -s "$idroid_src/$f" ]]; then
      echo "ERROR: fwprep prepare-session 未产出 $f: $idroid_src" >&2
      exit 2
    fi
  done
  mkdir -p "$dest"
  for f in identity platform registry.bin registry.version; do
    cp -f "$idroid_src/$f" "$dest/$f"
    chmod 0644 "$dest/$f"
  done
}

if [[ "$SEED_EXPLICIT" == "1" ]]; then
  [[ -d "$IDROID_SEED_DIR" ]] || { echo "ERROR: --seed 目录不存在: $IDROID_SEED_DIR" >&2; exit 2; }
  validate_idroid_artifacts "$IDROID_SEED_DIR" "$PROFILE" "$ENABLE_BATTERY" "$([[ -n "$PROFILE" ]] && echo 1 || echo 0)"
  deploy_idroid_artifacts "$IDROID_SEED_DIR"
elif [[ "$PROFILE_EXPLICIT" == "1" || "$ENABLE_BATTERY" == "1" ]]; then
  GEN_DIR="$S/idroid-artifacts"
  generate_idroid_artifacts "$GEN_DIR"
  validate_idroid_artifacts "$GEN_DIR" "$PROFILE" "$ENABLE_BATTERY" 1
  deploy_idroid_artifacts "$GEN_DIR"
else
  # 旧无 profile 设备：保留原有持久状态与 registry-wake.bin 回退行为，不覆盖已存在的 state 文件。
  if [[ ! -d "$IDROID_SEED_DIR" && -d "$(dirname "$REGISTRY_BIN")/idroid-seed" ]]; then
    IDROID_SEED_DIR="$(dirname "$REGISTRY_BIN")/idroid-seed"
  fi
  if [[ -d "$IDROID_SEED_DIR" ]]; then
    mkdir -p "$O/sys-caches.upper/idroid"
    cp -an "$IDROID_SEED_DIR/." "$O/sys-caches.upper/idroid/" 2>/dev/null || true
  fi
  if [[ -f "$REGISTRY_BIN" ]]; then
    mkdir -p "$O/sys-caches.upper/idroid"
    cp -f "$REGISTRY_BIN" "$O/sys-caches.upper/idroid/registry.bin"
    for seed_file in identity platform registry.version; do
      if [[ ! -f "$O/sys-caches.upper/idroid/$seed_file" && -f "$(dirname "$REGISTRY_BIN")/$seed_file" ]]; then
        cp -f "$(dirname "$REGISTRY_BIN")/$seed_file" "$O/sys-caches.upper/idroid/$seed_file"
      fi
    done
  fi
fi
if [[ -n "$PROFILE" ]]; then
  echo "profile=$PROFILE"
fi

# 裁剪缺失可执行文件的 launchd.plist 任务（避免无意义的持续 spawn 失败）；--net 时注册 idroid-dns 联网 DNS 桥。
if [[ -f "$FR/System/Library/xpc/launchd.plist" ]]; then
  cp -f "$FR/System/Library/xpc/launchd.plist" "$O/sys-xpc.upper/launchd.plist"
  chmod 0644 "$O/sys-xpc.upper/launchd.plist"
  python3 - "$O/sys-xpc.upper/launchd.plist" "$FR" "$ENABLE_NET" "$O/ld.upper" "$O/private.upper" <<'PY'
import os, plistlib, shutil, struct, sys
p, fr, net_enabled, ld_upper, private_upper = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
d = plistlib.load(open(p, 'rb'))
removed = 0
for sect in ('LaunchDaemons', 'LaunchAgents'):
    jobs = d.get(sect, {})
    for label, job in list(jobs.items()):
        prog = job.get('Program') or ((job.get('ProgramArguments') or [None])[0])
        if isinstance(prog, str) and prog.startswith('/') and not os.path.exists(fr + prog):
            del jobs[label]
            removed += 1
os.makedirs(ld_upper, exist_ok=True)
os.chmod(ld_upper, 0o755)
# 去除 analyticsd 的 MTShim listener：macOS 15 的 analyticsd 在此 listener 上触发 XPC API Misuse SIGILL。
analytics_src = os.path.join(fr, 'System/Library/LaunchDaemons/com.apple.analyticsd.plist')
if os.path.exists(analytics_src):
    with open(analytics_src, 'rb') as f:
        analytics = plistlib.load(f)
    ms = analytics.get('MachServices')
    if isinstance(ms, dict):
        ms.pop('com.apple.analyticsd.messagetracer', None)
    analytics_out = os.path.join(ld_upper, 'com.apple.analyticsd.plist')
    with open(analytics_out, 'wb') as f:
        plistlib.dump(analytics, f, fmt=plistlib.FMT_XML)
    os.chmod(analytics_out, 0o644)
# 修复 /private/var/db/analyticsd 的 guest 属主为 _analyticsd (263:263)，
# 使 analyticsd 启动时的 home 目录属主检查通过，跳过 MTShim listener 创建。
analytics_db_src = os.path.join(fr, 'private/var/db/analyticsd')
if os.path.isdir(analytics_db_src):
    analytics_db_upper = os.path.join(private_upper, 'var/db/analyticsd')
    if not os.path.isdir(analytics_db_upper):
        os.makedirs(os.path.dirname(analytics_db_upper), exist_ok=True)
        shutil.copytree(analytics_db_src, analytics_db_upper, symlinks=True)
    for dirpath, dirnames, filenames in os.walk(analytics_db_upper, topdown=True, followlinks=False):
        for entry in [dirpath] + [os.path.join(dirpath, n) for n in dirnames + filenames]:
            if os.path.islink(entry):
                continue
            try:
                os.setxattr(entry, b'user.idroid.owner', struct.pack('<II', 263, 263), follow_symlinks=False)
            except OSError as exc:
                print(f'warning: setxattr failed on {entry}: {exc}', file=sys.stderr)
if net_enabled == '1':
    # 与 tools/fwprep/macos.go ensureMacGuestJobs 保持一致：
    # 将 com.apple.dnssd.service 从 mDNSResponder 转交给 dev.idroid.dns（/usr/libexec/idroid-dns）。
    lds = d.setdefault('LaunchDaemons', {})
    dnssd = 'com.apple.dnssd.service'
    mdns_key = '/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist'
    mdns = lds.get(mdns_key)
    if isinstance(mdns, dict):
        ms = mdns.get('MachServices')
        if isinstance(ms, dict):
            ms.pop(dnssd, None)
        mdns_out = os.path.join(ld_upper, 'com.apple.mDNSResponder.plist')
        with open(mdns_out, 'wb') as f:
            plistlib.dump(mdns, f, fmt=plistlib.FMT_XML)
        os.chmod(mdns_out, 0o644)
    dns_job = {
        'Label': 'dev.idroid.dns',
        'ProgramArguments': ['/usr/libexec/idroid-dns'],
        'UserName': 'root',
        'MachServices': {dnssd: True},
        'RunAtLoad': True,
        'KeepAlive': True,
    }
    lds['/System/Library/LaunchDaemons/dev.idroid.dns.plist'] = dns_job
    dns_out = os.path.join(ld_upper, 'dev.idroid.dns.plist')
    with open(dns_out, 'wb') as f:
        plistlib.dump(dns_job, f, fmt=plistlib.FMT_XML)
    os.chmod(dns_out, 0o644)
plistlib.dump(d, open(p, 'wb'), fmt=plistlib.FMT_BINARY)
os.chmod(p, 0o644)
print(f"pruned missing-program launchd jobs: {removed}")
PY
fi

# 可选联网模式：生成同步后的 resolv.conf，保留宿主机原始 DNS 并追加 systemd-resolved 上游 DNS 兜底。
if [[ "$ENABLE_NET" == "1" ]]; then
  python3 - "$S/resolv.conf" <<'PY'
import os, sys

out_path = sys.argv[1]
nameservers = []
search_domains = []
options = []

def add_ns(ip):
    ip = ip.strip()
    # ikernel resolve4_linux_dns 最多顺序尝试 4 个 nameserver
    if ip and ip not in nameservers and len(nameservers) < 4:
        nameservers.append(ip)

def parse_resolv(path, append_fallback=False):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#') or line.startswith(';'):
                    continue
                parts = line.split()
                key = parts[0]
                if key == 'nameserver' and len(parts) >= 2:
                    ip = parts[1]
                    if append_fallback and (ip.startswith('127.') or ip == '::1'):
                        continue
                    add_ns(ip)
                elif not append_fallback and key == 'search' and len(parts) >= 2:
                    val = ' '.join(parts[1:])
                    if val not in search_domains:
                        search_domains.append(val)
                elif not append_fallback and key == 'options' and len(parts) >= 2:
                    val = ' '.join(parts[1:])
                    if val not in options:
                        options.append(val)
    except FileNotFoundError:
        pass

parse_resolv('/etc/resolv.conf', append_fallback=False)
parse_resolv('/run/systemd/resolve/resolv.conf', append_fallback=True)

lines = ['# Generated by Cider --net from host DNS configuration']
for ip in nameservers:
    lines.append(f'nameserver {ip}')
for s in search_domains:
    lines.append(f'search {s}')
for o in options:
    lines.append(f'options {o}')
tmp_path = out_path + '.tmp'
with open(tmp_path, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
os.chmod(tmp_path, 0o644)
os.replace(tmp_path, out_path)
if not nameservers:
    print('WARNING: 宿主机未发现可用 nameserver，guest DNS 解析可能不可用', file=sys.stderr)
PY
fi

# 组装 bwrap：--unshare-user --uid 0 --gid 0 使 overlayfs 覆盖只读 FUSE 具备完整写权限，
# 同时宿主机普通用户 uid 在 userns 内映射为 0，与 SO_PEERCRED 验权及 SCM_RIGHTS 零拷贝完全兼容。
# 默认使用 --unshare-net 保持离线网络隔离；--net / CIDER_NET=1 时去掉 --unshare-net 以共享宿主机网络。
wrap=(
  bwrap
  --die-with-parent
  --unshare-user --uid 0 --gid 0
  --unshare-pid
)
if [[ "$ENABLE_NET" != "1" ]]; then
  wrap+=(--unshare-net)
fi
wrap+=(--ro-bind / /)
if [[ "$ENABLE_NET" == "1" ]]; then
  # 覆盖容器内的 /etc/resolv.conf（不修改宿主机文件），供 ikernel 的 resolve4_linux_dns 读取。
  wrap+=(--ro-bind "$S/resolv.conf" /etc/resolv.conf)
fi
wrap+=(
  --proc /proc
  --dev /dev
  --bind "$S" "$S"
  --bind "$STATE_DIR" "$STATE_DIR"
)

ln -sfn private/etc "$R/etc"
ln -sfn private/var "$R/var"
ln -sfn private/tmp "$R/tmp"
for p in System usr bin sbin Library Applications opt cores Volumes private; do
  mkdir -p "$R/$p"
  wrap+=(--ro-bind "$FR/$p" "$R/$p")
done
if [[ "$ENABLE_NET" == "1" ]]; then
  # --net 模式：通过 overlay 注入 /usr/libexec/idroid-dns。
  wrap+=(
    --overlay-src "$FR/usr/libexec"
    --overlay "$O/usr-libexec.upper" "$O/usr-libexec.work" "$R/usr/libexec"
  )
fi
# LaunchDaemons overlay 始终挂载（用于裁剪 analyticsd 的 messagetracer MachService；--net 时也用于 DNS plist）。
wrap+=(
  --overlay-src "$FR/System/Library/LaunchDaemons"
  --overlay "$O/ld.upper" "$O/ld.work" "$R/System/Library/LaunchDaemons"
)

# 统一可写 Darwin Data 叠加层（替代原先 20+ 条零散手写 --bind）
wrap+=(
  --overlay-src "$FR/private" --overlay "$O/private.upper" "$O/private.work" "$R/private"
  --overlay-src "$FR/Library" --overlay "$O/Library.upper" "$O/Library.work" "$R/Library"
  --overlay-src "$FR/System/Library/Caches" --overlay "$O/sys-caches.upper" "$O/sys-caches.work" "$R/System/Library/Caches"
  --overlay-src "$FR/System/Library/xpc" --overlay "$O/sys-xpc.upper" "$O/sys-xpc.work" "$R/System/Library/xpc"
)

if [[ -d "$FR/System/Volumes/Preboot" ]]; then
  wrap+=(
    --overlay-src "$FR/System/Volumes/Preboot" \
    --overlay "$O/sys-preboot.upper" "$O/sys-preboot.work" "$R/System/Volumes/Preboot"
  )
fi

if [[ "$ENABLE_GPU" == "1" ]]; then
  mkdir -p "$S/gpu-ext.upper/reims-graphics.bundle" "$S/gpu-ext.work"
  cp -a "$GPU_BUNDLE/." "$S/gpu-ext.upper/reims-graphics.bundle/"
  wrap+=(
    --overlay-src "$FR/System/Library/Extensions" \
    --overlay "$S/gpu-ext.upper" "$S/gpu-ext.work" "$R/System/Library/Extensions"
  )
fi

# 可选的 x86_64 CoreAudio HAL：只放入本次会话的临时 upper 目录并叠加在
# /Library/Audio/Plug-Ins/HAL 上，不写原盘也不落入持久化 state 目录。
set_audio_overlay_permissions() {
  local root="$1"
  python3 - "$root" <<'PY'
import os, stat, sys

root = sys.argv[1]
st = os.lstat(root)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    sys.exit(f"ERROR: --audio overlay 根目录无效: {root}")
os.chmod(root, 0o755)
for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
    keep = []
    for name in sorted(dirnames):
        path = os.path.join(dirpath, name)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        os.chmod(path, 0o755)
        keep.append(name)
    dirnames[:] = keep
    for name in sorted(filenames):
        path = os.path.join(dirpath, name)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        os.chmod(path, 0o755 if (st.st_mode & 0o111) else 0o644)
PY
}
if [[ "$ENABLE_AUDIO" == "1" ]]; then
  if [[ "$AUDIO_HAL_MODE" == "present" ]]; then
    mkdir -p "$S/audio-hal.upper/iDroidAudio.driver" "$S/audio-hal.work"
    cp -a "$AUDIO_HAL/." "$S/audio-hal.upper/iDroidAudio.driver/"
    set_audio_overlay_permissions "$S/audio-hal.upper"
    wrap+=(
      --overlay-src "$AUDIO_HAL_LOWER" \
      --overlay "$S/audio-hal.upper" "$S/audio-hal.work" "$R/Library/Audio/Plug-Ins/HAL"
    )
  else
    # fullroot 没有 HAL 目录（常见于精简只读合并根）：以只读 Plug-Ins 为 lower 叠加父目录，
    # 把 driver 放入会话临时 upper 的 HAL/ 下，不改原盘、不创建持久 state 目录。
    mkdir -p "$S/audio-hal.upper/HAL/iDroidAudio.driver" "$S/audio-hal.work"
    cp -a "$AUDIO_HAL/." "$S/audio-hal.upper/HAL/iDroidAudio.driver/"
    set_audio_overlay_permissions "$S/audio-hal.upper"
    wrap+=(
      --overlay-src "$AUDIO_HAL_LOWER" \
      --overlay "$S/audio-hal.upper" "$S/audio-hal.work" "$R/Library/Audio/Plug-Ins"
    )
  fi
fi

if ((wifi)); then
  wifi_args=(--wifi-socket "$S/sockets/wifi.sock")
  hw_args+=("${wifi_args[@]}")
fi
if ((${#hw_args[@]})); then
  [[ -x "$FR/usr/bin/nc" ]] || { echo "ERROR: 硬件桥需要 macOS /usr/bin/nc" >&2; exit 2; }
  mkdir "$S/hw"
  install -m 0755 "$HARDWARE/cider-hw" "$S/hw/cider-hw"
  wrap+=(--ro-bind "$S/hw" "$R/CiderHardware")
  if ((brightness || wifi_control)); then
    pane="${CIDER_HARDWARE_PANE:-$REPO_ROOT/build/hardware/Cider Hardware.prefPane}"
    sdk="${CIDER_MACOS_SDK:-$FR/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk}"
    if [[ -z "${CIDER_HARDWARE_PANE:-}" && -d "$sdk" && ! -f "$pane/Contents/Info.plist" ]]; then
      pane="$S/pane/Cider Hardware.prefPane"
      CIDER_MACOS_SDK="$sdk" "$SCRIPT_DIR/build-hardware-pane.sh" "$S/pane" ||
        echo "WARNING: Cider 硬件面板构建失败" >&2
    fi
    if [[ -f "$pane/Contents/Info.plist" && -x "$pane/Contents/MacOS/CiderHardware" ]]; then
      mkdir -p "$S/prefs.upper" "$S/prefs.work"
      cp -R "$pane" "$S/prefs.upper/Cider Hardware.prefPane"
      set_audio_overlay_permissions "$S/prefs.upper"
      wrap+=(--overlay-src "$FR/Library/PreferencePanes"
             --overlay "$S/prefs.upper" "$S/prefs.work" "$R/Library/PreferencePanes")
    elif [[ -n "${CIDER_HARDWARE_PANE:-}" ]]; then
      echo "ERROR: CIDER_HARDWARE_PANE 无效" >&2; exit 2
    else
      echo "WARNING: 未安装 Cider 硬件面板。请先运行 scripts/build-hardware-pane.sh" >&2
    fi
  fi
fi

hw_env=()
if ((${#hw_args[@]})); then
  hw_env+=(--setenv CIDER_INTEL_HARDWARE "$S/hw")
  if ((wifi_control)); then hw_env+=(--setenv CIDER_INTEL_WIFI_CONTROL 1); fi
fi

# 隐私与运行时隔离层（叠加在统一 overlay 之上）
wrap+=(
  --bind "$O/iso-Users" "$R/Users"
  --bind "$O/iso-Keychains" "$R/Library/Keychains"
  --bind "$O/iso-trustd" "$R/private/var/protected/trustd"
  --bind "$O/iso-mds" "$R/private/var/db/mds"
  --bind "$O/iso-dslocal" "$R/private/var/db/dslocal"
  --bind "$O/iso-fseventsd" "$R/.fseventsd"
  --clearenv
  "${hw_env[@]}"
  --setenv PATH /usr/bin:/bin
  --chdir "$S"
  --
)

# 在容器内完成一次性会话初始化（不依赖宿主机写原盘；passwd/group 采用读-改-原子替换避免 FUSE copy-up 权限限制）
"${wrap[@]}" python3 - "$R" <<'PY'
import os, sys
R = sys.argv[1]
for d in ('private/var/run', 'private/var/log/com.apple.xpc.launchd', 'private/var/db/hidd'):
    os.makedirs(os.path.join(R, d), exist_ok=True)

def ensure_lines(rel, entries):
    p = os.path.join(R, rel)
    try:
        text = open(p, 'r', encoding='utf-8').read()
    except FileNotFoundError:
        text = ''
    lines = text.splitlines()
    changed = False
    for prefix, line in entries:
        if not any(l.startswith(prefix) for l in lines):
            lines.append(line)
            changed = True
    if changed:
        tmp = p + '.cider.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)

ensure_lines('private/etc/passwd', [
    ('_hidd:', '_hidd:*:261:261:HID Service User:/var/db/hidd:/usr/bin/false'),
    ('darwin:', 'darwin:*:501:20:Darwin:/Users/darwin:/bin/zsh'),
])
ensure_lines('private/etc/group', [
    ('_hidd:', '_hidd:*:261:'),
    ('staff:', 'staff:*:20:root'),
])
PY

# 可选联网模式：将同步后的 DNS 配置写入 guest overlay 的 /etc/resolv.conf 目标（保持原盘符号链接结构）。
if [[ "$ENABLE_NET" == "1" ]]; then
  "${wrap[@]}" python3 - "$R" "$S/resolv.conf" <<'PY'
import os, sys

root, src = sys.argv[1], sys.argv[2]
with open(src, 'r', encoding='utf-8') as f:
    content = f.read()

etc_dir = os.path.join(root, 'private/etc')
etc_resolv = os.path.join(etc_dir, 'resolv.conf')
os.makedirs(etc_dir, exist_ok=True)
# 原盘 /etc/resolv.conf 通常是指向 ../var/run/resolv.conf 的符号链接；保持该结构并写入 overlay 可写目标。
if os.path.islink(etc_resolv):
    dst = os.path.join(root, 'private/var/run/resolv.conf')
    os.makedirs(os.path.dirname(dst), exist_ok=True)
else:
    dst = etc_resolv

tmp = dst + '.cider.tmp'
with open(tmp, 'w', encoding='utf-8') as f:
    f.write(content)
os.chmod(tmp, 0o644)
try:
    os.replace(tmp, dst)
except OSError:
    # 某些 overlayfs 配置下对 lower 层文件的 rename 可能失败，回退为直接覆写触发 copy-up。
    with open(dst, 'w', encoding='utf-8') as f:
        f.write(content)
    os.chmod(dst, 0o644)
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
PY
fi

# 预置标准测试账户 darwin (uid 501, 密码: darwin)
"${wrap[@]}" python3 - "$R" <<'PY'
import hashlib, os, plistlib, struct, sys, zlib
root = sys.argv[1]
salt = hashlib.sha256(b'idroid-macos-darwin-501').digest()
entropy = hashlib.pbkdf2_hmac('sha512', b'darwin', salt, 40000, 128)
shadow = plistlib.dumps({'SALTED-SHA512-PBKDF2': {'entropy': entropy, 'iterations': 40000, 'salt': salt}}, fmt=plistlib.FMT_BINARY)
policy = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    b'<plist version="1.0"><dict><key>failedLoginCount</key><integer>0</integer>'
    b'<key>failedLoginTimestamp</key><integer>0</integer></dict></plist>\n'
)
user_guid = 'DAC00501-0000-4000-8000-000000000501'
user = {
    'name': ['darwin'],
    'realname': ['Darwin'],
    'uid': ['501'],
    'gid': ['20'],
    'home': ['/Users/darwin'],
    'shell': ['/bin/zsh'],
    'passwd': ['********'],
    'hint': ['Password: darwin'],
    'generateduid': [user_guid],
    'record_daemon_version': ['10070000'],
    'authentication_authority': [';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>'],
    'ShadowHashData': [shadow],
    'accountPolicyData': [policy],
}
p = os.path.join(root, 'private/var/db/dslocal/nodes/Default/users/darwin.plist')
os.makedirs(os.path.dirname(p), exist_ok=True)
if not os.path.exists(p):
    plistlib.dump(user, open(p, 'wb'), fmt=plistlib.FMT_BINARY)
    os.chmod(p, 0o600)

# 将预置账户 darwin 加入 admin 组（gid 80），并清理原盘真实用户的残留成员项，
# 使 %admin ALL=(ALL) ALL 的 sudo / 管理员授权正常生效。
admin_p = os.path.join(root, 'private/var/db/dslocal/nodes/Default/groups/admin.plist')
if os.path.exists(admin_p):
    with open(admin_p, 'rb') as f:
        admin = plistlib.load(f)
    root_guid = 'FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000'
    valid_users = {'root', 'darwin'}
    valid_guids = {root_guid, user_guid}
    users_list = [u for u in admin.get('users', []) if u in valid_users]
    for u in ('root', 'darwin'):
        if u not in users_list:
            users_list.append(u)
    members_list = [g for g in admin.get('groupmembers', []) if g in valid_guids]
    for g in (root_guid, user_guid):
        if g not in members_list:
            members_list.append(g)
    if admin.get('users') != users_list or admin.get('groupmembers') != members_list:
        admin['users'] = users_list
        admin['groupmembers'] = members_list
        tmp_p = admin_p + '.tmp'
        with open(tmp_p, 'wb') as f:
            plistlib.dump(admin, f, fmt=plistlib.FMT_BINARY)
        os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, admin_p)

# 为预置账户的 generateduid 补齐默认登录壁纸（不覆盖已有文件）：
# SecurityAgent/LoginUIKit 加载登录界面时会读取 /var/db/Wallpapers/<GUID>/Wallpaper.png，
# 缺失会导致 NSCocoaErrorDomain (4864) 并卡在黑屏不发出 securityAgentUIShown。
wp_root = os.path.join(root, 'private/var/db/Wallpapers')
wp_dir = os.path.join(wp_root, user_guid)
wp_path = os.path.join(wp_dir, 'Wallpaper.png')
os.makedirs(wp_dir, exist_ok=True)
os.chmod(wp_root, 0o755)
os.chmod(wp_dir, 0o755)
if not os.path.exists(wp_path):
    def _png_chunk(tag, data):
        return (struct.pack('>I', len(data)) + tag + data +
                struct.pack('>I', zlib.crc32(tag + data) & 0xFFFFFFFF))
    w, h = 1440, 900
    row = b'\x00' + bytes((36, 48, 66)) * w
    raw = zlib.compress(row * h, level=1)
    png = (b'\x89PNG\r\n\x1a\n' +
           _png_chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) +
           _png_chunk(b'IDAT', raw) +
           _png_chunk(b'IEND', b''))
    with open(wp_path, 'wb') as f:
        f.write(png)
    os.chmod(wp_path, 0o644)

# 动态读取当前系统的 SystemVersion.plist（不硬编码特定版本号），
# 为新建测试账户预置标准 OOBE 已完成偏好，避免首次登录被 MiniLauncher/SetupAssistant 向导阻塞。
sv_path = os.path.join(root, 'System/Library/CoreServices/SystemVersion.plist')
prod_ver, build_ver = '15.0', '24A000'
if os.path.exists(sv_path):
    try:
        sv = plistlib.load(open(sv_path, 'rb'))
        prod_ver = sv.get('ProductVersion', prod_ver)
        build_ver = sv.get('ProductBuildVersion', build_ver)
    except Exception:
        pass
setup_done = os.path.join(root, 'private/var/db/.AppleSetupDone')
if not os.path.exists(setup_done):
    open(setup_done, 'wb').close()
sa_plist = {
    'DidSeeCloudSetup': True,
    'DidSeeSiriSetup': True,
    'DidSeePrivacy': True,
    'DidSeeTouchIDSetup': True,
    'DidSeeScreenTime': True,
    'DidSeeAppearanceSetup': True,
    'DidSeeTrueTonePrivacy': True,
    'DidSeeiCloudLoginForStorageServices': True,
    'DidSeeActivationLock': True,
    'DidSeeAccessibility': True,
    'DidSeeApplePaySetup': True,
    'DidSeeSyncSetup': True,
    'DidSeeSyncSetup2': True,
    'DidSeeAvatarSetup': True,
    'MiniBuddyLaunchedPostLogin': True,
    'MiniBuddyShouldLaunchToResumeSetup': False,
    'LastSeenCloudProductVersion': prod_ver,
    'LastSeenBuddyBuildVersion': build_ver,
    'LastPreLoginTasksPerformedVersion': prod_ver,
    'LastPreLoginTasksPerformedBuild': build_ver,
}
prefs_dir = os.path.join(root, 'Users/darwin/Library/Preferences')
os.makedirs(prefs_dir, exist_ok=True)
sa_path = os.path.join(prefs_dir, 'com.apple.SetupAssistant.plist')
if not os.path.exists(sa_path):
    plistlib.dump(sa_plist, open(sa_path, 'wb'), fmt=plistlib.FMT_BINARY)
    os.chmod(sa_path, 0o666)
PY

if ((${#hw_args[@]})); then
  python3 -B "$HARDWARE/service.py" --socket "$S/hw/control.sock" "${hw_args[@]}" \
    >"$L/hardware.log" 2>&1 &
  hw_pid=$!
  for _ in {1..100}; do
    [[ ! -S "$S/hw/control.sock" ]] && kill -0 "$hw_pid" 2>/dev/null || break
    sleep 0.1
  done
  if [[ ! -S "$S/hw/control.sock" ]] || ! kill -0 "$hw_pid" 2>/dev/null; then
    echo "ERROR: 硬件桥启动失败" >&2
    tail -n 8 "$L/hardware.log" >&2
    exit 1
  fi
  if ((brightness)); then backlight_socket="$S/hw/control.sock.panel"; fi
fi

if [[ "$HEADLESS" != "1" && "$ENABLE_GPU_DIRECT" != "1" ]]; then
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
  CIDER_BACKLIGHT_SOCKET="${backlight_socket:-}" "$PANEL" \
    --socket "$S/sockets/panel.sock" \
    --width "$WIDTH" --height "$HEIGHT" \
    --title "$TITLE" \
    --connect-retries 700 --retry-delay-ms 100 \
    >"$L/panel.out" 2>"$L/panel.err" &
  panel_pid=$!
fi

gpu_args=()
if [[ "$ENABLE_GPU" == "1" ]]; then
  gpu_host_args=(--guest-arch x86_64 --surface-ram "$GPU_SURFACE_RAM")
  if [[ "$GPU_VERBOSE" == "1" ]]; then
    gpu_host_args=(-v "${gpu_host_args[@]}")
  fi
  if [[ "$ENABLE_GPU_DIRECT" == "1" ]]; then
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
    gpu_host_args+=(--mode "${PANEL_WIDTH}x${PANEL_HEIGHT}" --display "direct:$S/sockets/panel.sock")
  fi
  CIDER_TITLE="$TITLE" "$GPU_HOST" "${gpu_host_args[@]}" \
    "$S/sockets/gpu.sock" >"$L/gpu-host.log" 2>&1 &
  gpu_pid=$!
  for _ in $(seq 1 50); do
    [[ -S "$S/sockets/gpu.sock" ]] && break
    sleep 0.1
  done
  [[ -S "$S/sockets/gpu.sock" ]] || {
    echo "ERROR: gpu-host 未在 5s 内监听 $S/sockets/gpu.sock" >&2
    tail -n 30 "$L/gpu-host.log" >&2 || true
    exit 1
  }
  gpu_args=(--gpu "$S/sockets/gpu.sock")
fi

refresh_args=()
if [[ -n "$GUEST_REFRESH_HZ" ]]; then
  refresh_args=(--refresh "$GUEST_REFRESH_HZ")
fi

audio_args=()
if [[ "$ENABLE_AUDIO" == "1" ]]; then
  "$AUDIO_BIN" --socket "$S/sockets/audio.sock" --backend "$AUDIO_BACKEND" --wait-ms forever \
    >"$L/cider-audio.log" 2>&1 &
  audio_pid=$!
  audio_args=(--audio-socket "$S/sockets/audio.sock")
fi

battery_args=()
if [[ "$ENABLE_BATTERY" == "1" ]]; then
  python3 "$BATTERY_SCRIPT" --socket "$S/sockets/battery.sock" \
    >"$L/cider-battery.log" 2>&1 &
  battery_pid=$!
  battery_args=(--battery-socket "$S/sockets/battery.sock")
fi

cmd=("${wrap[@]}" "$CIDER" --boot-mode launchd --session-dir "$S" --panel-socket "$S/sockets/panel.sock" --panel "${PANEL_WIDTH}x${PANEL_HEIGHT}@${PANEL_PPI}" "${refresh_args[@]}" "${gpu_args[@]}" "${audio_args[@]}" "${battery_args[@]}" "${wifi_args[@]}" --dyld -- /sbin/launchd)
rc=0
if [[ -n "$TIMEOUT" ]]; then
  timeout -k 5s "$TIMEOUT" "${cmd[@]}" >"$L/boot.out" 2>"$L/boot.err" || rc=$?
else
  "${cmd[@]}" >"$L/boot.out" 2>"$L/boot.err" || rc=$?
fi
if ((rc != 0)); then
  # Forward the diagnostic before EXIT removes the private session.
  tail -n 12 "$L/boot.err" >&2
  if [[ -s "$L/panel.err" ]]; then tail -n 6 "$L/panel.err" >&2; fi
fi
echo "runner=$rc" | tee "$L/status"
exit "$rc"
