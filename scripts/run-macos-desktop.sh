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
CIDER="${CIDER_BIN:-/tmp/cider-ports-build/upstream/cider}"
PANEL="${CIDER_PANEL_BIN:-/tmp/cider-ports-build/host/linux/panel/cider-panel-wayland}"
STAGE_DIR="${CIDER_STAGE_DIR:-/tmp/cider-m3-ws/stage}"
IDROID_SEED_DIR="${CIDER_IDROID_SEED:-/tmp/cider-m2-launchd/m2daemons/cider-5421086fa5dcecb8/root/System/Library/Caches/idroid}"
REGISTRY_BIN="${CIDER_REGISTRY_BIN:-/tmp/cider-m3-ws/registry-wake.bin}"
IDROID_DNS_BIN="${CIDER_IDROID_DNS_BIN:-$REPO_ROOT/build/guest-dns/idroid-dns-x86_64}"
WIDTH="${CIDER_WIDTH:-1440}"
HEIGHT="${CIDER_HEIGHT:-900}"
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
STATE_DIR="${CIDER_STATE_DIR:-$STAGE_DIR/state}"
FRESH=0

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
      shift 2
      ;;
    --refresh-hz=*)
      REFRESH_HZ="${1#*=}"
      [[ -n "$REFRESH_HZ" ]] || { echo "ERROR: --refresh-hz 需要刷新率数值参数" >&2; exit 2; }
      shift
      ;;
    --fresh) FRESH=1; shift ;;
    --gpu) ENABLE_GPU=1; shift ;;
    --gpu-direct) ENABLE_GPU=1; ENABLE_GPU_DIRECT=1; shift ;;
    --net) ENABLE_NET=1; shift ;;
    -h|--help)
      echo "用法: $0 [--state-dir 目录] [--fresh] [--gpu] [--gpu-direct] [--refresh-hz HZ] [--net]"
      echo "状态目录默认由 CIDER_STATE_DIR 指定，否则为 CIDER_STAGE_DIR/state。"
      echo "--fresh 清除该目录内由本脚本管理的持久状态。"
      echo "--gpu   启用桌面 Linux Vulkan 1.4 硬件 GPU 加速（等价于 CIDER_GPU=1）。"
      echo "--gpu-direct 启用 GPU 加速并由 gpu-host 直接打开 Wayland/Vulkan 窗口（不启动 cider-panel-wayland；等价于 CIDER_GPU=1 CIDER_GPU_DIRECT=1）。"
      echo "--net   启用宿主机网络共享、通告 DNS 同步及 idroid-dns 联网 DNS 桥（等价于 CIDER_NET=1；默认保持离线隔离）。"
      echo "        提示：普通用户 ICMP ping 需宿主机 net.ipv4.ping_group_range 包含当前用户 gid。"
      exit 0
      ;;
    *) echo "ERROR: 未知参数: $1" >&2; exit 2 ;;
  esac
done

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
echo "session=$S"
echo "state=$STATE_DIR"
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
cleanup() {
  if [[ -n "$panel_pid" ]]; then
    kill "$panel_pid" 2>/dev/null || true
    wait "$panel_pid" 2>/dev/null || true
  fi
  if [[ -n "$gpu_pid" ]]; then
    kill "$gpu_pid" 2>/dev/null || true
    wait "$gpu_pid" 2>/dev/null || true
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
if [[ "$ENABLE_NET" == "1" ]]; then
  # --net 模式：为 /usr/libexec（注入 idroid-dns）与 LaunchDaemons（覆盖 plist）准备独立 overlay 层。
  for layer in usr-libexec ld; do
    [[ ! -L "$O/$layer.upper" ]] || { echo "ERROR: upper 目录不能是符号链接: $O/$layer.upper" >&2; exit 2; }
    mkdir -p "$O/$layer.upper" "$O/$layer.work"
    chmod 0755 "$O/$layer.upper"
  done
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

# 预置 Cider 身份与 IORegistry 镜像（如提供）；若旧种子路径不存在，自动回退到 registry 同级的持久化 idroid-seed。
if [[ -z "${CIDER_IDROID_SEED:-}" && ! -d "$IDROID_SEED_DIR" && -d "$(dirname "$REGISTRY_BIN")/idroid-seed" ]]; then
  IDROID_SEED_DIR="$(dirname "$REGISTRY_BIN")/idroid-seed"
fi
if [[ -d "$IDROID_SEED_DIR" ]]; then
  mkdir -p "$O/sys-caches.upper/idroid"
  cp -an "$IDROID_SEED_DIR/." "$O/sys-caches.upper/idroid/" 2>/dev/null || true
fi
if [[ -f "$REGISTRY_BIN" ]]; then
  mkdir -p "$O/sys-caches.upper/idroid"
  cp -f "$REGISTRY_BIN" "$O/sys-caches.upper/idroid/registry.bin"
  for seed_file in identity registry.version; do
    if [[ ! -f "$O/sys-caches.upper/idroid/$seed_file" && -f "$(dirname "$REGISTRY_BIN")/$seed_file" ]]; then
      cp -f "$(dirname "$REGISTRY_BIN")/$seed_file" "$O/sys-caches.upper/idroid/$seed_file"
    fi
  done
fi

# 裁剪缺失可执行文件的 launchd.plist 任务（避免无意义的持续 spawn 失败）；--net 时注册 idroid-dns 联网 DNS 桥。
if [[ -f "$FR/System/Library/xpc/launchd.plist" ]]; then
  cp -f "$FR/System/Library/xpc/launchd.plist" "$O/sys-xpc.upper/launchd.plist"
  chmod 0644 "$O/sys-xpc.upper/launchd.plist"
  python3 - "$O/sys-xpc.upper/launchd.plist" "$FR" "$ENABLE_NET" "$O/ld.upper" <<'PY'
import os, plistlib, sys
p, fr, net_enabled, ld_upper = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
d = plistlib.load(open(p, 'rb'))
removed = 0
for sect in ('LaunchDaemons', 'LaunchAgents'):
    jobs = d.get(sect, {})
    for label, job in list(jobs.items()):
        prog = job.get('Program') or ((job.get('ProgramArguments') or [None])[0])
        if isinstance(prog, str) and prog.startswith('/') and not os.path.exists(fr + prog):
            del jobs[label]
            removed += 1
if net_enabled == '1':
    # 与 tools/fwprep/macos.go ensureMacGuestJobs 保持一致：
    # 将 com.apple.dnssd.service 从 mDNSResponder 转交给 dev.idroid.dns（/usr/libexec/idroid-dns）。
    lds = d.setdefault('LaunchDaemons', {})
    dnssd = 'com.apple.dnssd.service'
    mdns_key = '/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist'
    mdns = lds.get(mdns_key)
    os.makedirs(ld_upper, exist_ok=True)
    os.chmod(ld_upper, 0o755)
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
  # --net 模式：通过 overlay 注入 /usr/libexec/idroid-dns 并覆盖 LaunchDaemons 中的 DNS 相关 plist。
  wrap+=(
    --overlay-src "$FR/usr/libexec"
    --overlay "$O/usr-libexec.upper" "$O/usr-libexec.work" "$R/usr/libexec"
    --overlay-src "$FR/System/Library/LaunchDaemons"
    --overlay "$O/ld.upper" "$O/ld.work" "$R/System/Library/LaunchDaemons"
  )
fi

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

# 隐私与运行时隔离层（叠加在统一 overlay 之上）
wrap+=(
  --bind "$O/iso-Users" "$R/Users"
  --bind "$O/iso-Keychains" "$R/Library/Keychains"
  --bind "$O/iso-trustd" "$R/private/var/protected/trustd"
  --bind "$O/iso-mds" "$R/private/var/db/mds"
  --bind "$O/iso-dslocal" "$R/private/var/db/dslocal"
  --bind "$O/iso-fseventsd" "$R/.fseventsd"
  --clearenv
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

if [[ "$HEADLESS" != "1" && "$ENABLE_GPU_DIRECT" != "1" ]]; then
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}"
  "$PANEL" \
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
    gpu_host_args+=(--mode "${WIDTH}x${HEIGHT}" --display "direct:$S/sockets/panel.sock")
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
if [[ -n "$REFRESH_HZ" ]]; then
  refresh_args=(--refresh "$REFRESH_HZ")
fi

cmd=("${wrap[@]}" "$CIDER" --boot-mode launchd --session-dir "$S" --panel-socket "$S/sockets/panel.sock" --panel "${WIDTH}x${HEIGHT}" "${refresh_args[@]}" "${gpu_args[@]}" --dyld -- /sbin/launchd)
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
exit 0
