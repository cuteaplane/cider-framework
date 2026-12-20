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
#   3. 启动三缓冲 memfd 零拷贝 Wayland 面板（cider-panel-wayland）并运行原版 /sbin/launchd。

set -euo pipefail
umask 077
ulimit -c 0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

FR="${CIDER_FULLROOT:-/tmp/mnt/fullroot}"
CIDER="${CIDER_BIN:-/tmp/cider-ports-build/upstream/cider}"
PANEL="${CIDER_PANEL_BIN:-/tmp/cider-m3-ws/build/host/linux/panel/cider-panel-wayland}"
STAGE_DIR="${CIDER_STAGE_DIR:-/tmp/cider-m3-ws/stage}"
IDROID_SEED_DIR="${CIDER_IDROID_SEED:-/tmp/cider-m2-launchd/m2daemons/cider-5421086fa5dcecb8/root/System/Library/Caches/idroid}"
REGISTRY_BIN="${CIDER_REGISTRY_BIN:-/tmp/cider-m3-ws/registry-wake.bin}"
WIDTH="${CIDER_WIDTH:-1440}"
HEIGHT="${CIDER_HEIGHT:-900}"
TITLE="${CIDER_TITLE:-Cider macOS Desktop}"
TIMEOUT="${CIDER_TIMEOUT:-}"
HEADLESS="${CIDER_HEADLESS:-0}"
KEEP_SESSION="${CIDER_KEEP_SESSION:-0}"

[[ -d "$FR/System" && -e "$FR/System/Library/dyld" ]] || {
  echo "ERROR: 需要已挂载的只读合并根 CIDER_FULLROOT=$FR" >&2
  exit 2
}
[[ -x "$CIDER" ]] || { echo "ERROR: 找不到可执行 cider 二进制: $CIDER" >&2; exit 2; }
if [[ "$HEADLESS" != "1" && ! -x "$PANEL" ]]; then
  echo "ERROR: 找不到可执行 Wayland 面板: $PANEL" >&2
  exit 2
fi

mkdir -p "$STAGE_DIR/base"
exec 9>"$STAGE_DIR/.boot.lock"
flock -n 9 || { echo "ERROR: 另一个 Cider 桌面会话正在运行" >&2; exit 75; }

S="$(mktemp -d "$STAGE_DIR/base/cider-desktop-XXXXXX")"
R="$S/root"
L="$S/logs"
O="$S/ovl"
mkdir -p "$R" "$L" "$S/sockets" "$O"
echo "session=$S"

# 为每个统一 overlay 挂载点准备 upper/work 目录
for layer in private Library sys-caches sys-xpc; do
  mkdir -p "$O/$layer.upper" "$O/$layer.work"
done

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
chmod -R 0777 "$O/iso-Users/darwin"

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
        shutil.copy2(f, os.path.join(dst, kind, os.path.basename(f)))
PY

# 预置 Cider 身份与 IORegistry 镜像（如提供）
if [[ -d "$IDROID_SEED_DIR" ]]; then
  mkdir -p "$O/sys-caches.upper/idroid"
  cp -a "$IDROID_SEED_DIR/." "$O/sys-caches.upper/idroid/" 2>/dev/null || true
fi
if [[ -f "$REGISTRY_BIN" ]]; then
  mkdir -p "$O/sys-caches.upper/idroid"
  cp -f "$REGISTRY_BIN" "$O/sys-caches.upper/idroid/registry.bin"
fi

# 裁剪缺失可执行文件的 launchd.plist 任务（避免无意义的持续 spawn 失败）
if [[ -f "$FR/System/Library/xpc/launchd.plist" ]]; then
  cp -f "$FR/System/Library/xpc/launchd.plist" "$O/sys-xpc.upper/launchd.plist"
  chmod 0644 "$O/sys-xpc.upper/launchd.plist"
  python3 - "$O/sys-xpc.upper/launchd.plist" "$FR" <<'PY'
import os, plistlib, sys
p, fr = sys.argv[1], sys.argv[2]
d = plistlib.load(open(p, 'rb'))
removed = 0
for sect in ('LaunchDaemons', 'LaunchAgents'):
    jobs = d.get(sect, {})
    for label, job in list(jobs.items()):
        prog = job.get('Program') or ((job.get('ProgramArguments') or [None])[0])
        if isinstance(prog, str) and prog.startswith('/') and not os.path.exists(fr + prog):
            del jobs[label]
            removed += 1
plistlib.dump(d, open(p, 'wb'), fmt=plistlib.FMT_BINARY)
print(f"pruned missing-program launchd jobs: {removed}")
PY
fi

# 组装 bwrap：--unshare-user --uid 0 --gid 0 使 overlayfs 覆盖只读 FUSE 具备完整写权限，
# 同时宿主机普通用户 uid 在 userns 内映射为 0，与 SO_PEERCRED 验权及 SCM_RIGHTS 零拷贝完全兼容。
wrap=(
  bwrap
  --die-with-parent
  --unshare-user --uid 0 --gid 0
  --unshare-pid
  --unshare-net
  --ro-bind / /
  --proc /proc
  --dev /dev
  --bind "$S" "$S"
)

ln -sfn private/etc "$R/etc"
ln -sfn private/var "$R/var"
ln -sfn private/tmp "$R/tmp"
for p in System usr bin sbin Library Applications opt cores Volumes private; do
  mkdir -p "$R/$p"
  wrap+=(--ro-bind "$FR/$p" "$R/$p")
done

# 统一可写 Darwin Data 叠加层（替代原先 20+ 条零散手写 --bind）
wrap+=(
  --overlay-src "$FR/private" --overlay "$O/private.upper" "$O/private.work" "$R/private"
  --overlay-src "$FR/Library" --overlay "$O/Library.upper" "$O/Library.work" "$R/Library"
  --overlay-src "$FR/System/Library/Caches" --overlay "$O/sys-caches.upper" "$O/sys-caches.work" "$R/System/Library/Caches"
  --overlay-src "$FR/System/Library/xpc" --overlay "$O/sys-xpc.upper" "$O/sys-xpc.work" "$R/System/Library/xpc"
)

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

# 预置标准测试账户 darwin (uid 501, 密码: darwin)
"${wrap[@]}" python3 - "$R" <<'PY'
import hashlib, os, plistlib, sys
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
user = {
    'name': ['darwin'],
    'realname': ['Darwin'],
    'uid': ['501'],
    'gid': ['20'],
    'home': ['/Users/darwin'],
    'shell': ['/bin/zsh'],
    'passwd': ['********'],
    'hint': ['Password: darwin'],
    'generateduid': ['DAC00501-0000-4000-8000-000000000501'],
    'record_daemon_version': ['10070000'],
    'authentication_authority': [';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>'],
    'ShadowHashData': [shadow],
    'accountPolicyData': [policy],
}
p = os.path.join(root, 'private/var/db/dslocal/nodes/Default/users/darwin.plist')
os.makedirs(os.path.dirname(p), exist_ok=True)
plistlib.dump(user, open(p, 'wb'), fmt=plistlib.FMT_BINARY)
os.chmod(p, 0o600)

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
plistlib.dump(sa_plist, open(sa_path, 'wb'), fmt=plistlib.FMT_BINARY)
os.chmod(sa_path, 0o666)

# 动态计算当前系统版本对应的标准 loginwindow.plist 版本戳（domain = "loginwindow"），
# 使新创建的测试账户在首次登录时被识别为已完成本版本迁移，跳过 UserAccountUpdater 阻塞。
import re
ver_parts = [int(x) for x in (prod_ver.split('.') + ['0', '0', '0'])[:3]]
sys_ver_num = (ver_parts[0] << 24) | (ver_parts[1] << 16) | (ver_parts[2] << 8)
m_bld = re.match(r'^(\d+)([A-Z])(\d+)', build_ver)
if m_bld:
    b_major, b_letter, b_minor = int(m_bld.group(1)), ord(m_bld.group(2)) - ord('A'), int(m_bld.group(3))
    bld_ver_num = (b_major << 24) | (b_letter << 16) | (b_minor << 4)
else:
    bld_ver_num = 0
lw_plist = {
    'SystemVersionStampAsNumber': sys_ver_num,
    'BuildVersionStampAsNumber': bld_ver_num,
    'SystemVersionStampAsString': prod_ver,
    'BuildVersionStampAsString': build_ver,
}
lw_path = os.path.join(prefs_dir, 'loginwindow.plist')
plistlib.dump(lw_plist, open(lw_path, 'wb'), fmt=plistlib.FMT_BINARY)
os.chmod(lw_path, 0o666)
PY

panel_pid=""
cleanup() {
  if [[ -n "$panel_pid" ]]; then
    kill "$panel_pid" 2>/dev/null || true
    wait "$panel_pid" 2>/dev/null || true
  fi
  if [[ "$KEEP_SESSION" != "1" && -d "$S" ]]; then
    chmod -R u+rwx "$O" 2>/dev/null || true
    rm -rf "$S"
  fi
}
trap cleanup EXIT

if [[ "$HEADLESS" != "1" ]]; then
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

cmd=("${wrap[@]}" "$CIDER" --boot-mode launchd --session-dir "$S" --panel-socket "$S/sockets/panel.sock" --dyld -- /sbin/launchd)
rc=0
if [[ -n "$TIMEOUT" ]]; then
  timeout -k 5s "$TIMEOUT" "${cmd[@]}" >"$L/boot.out" 2>"$L/boot.err" || rc=$?
else
  "${cmd[@]}" >"$L/boot.out" 2>"$L/boot.err" || rc=$?
fi
echo "runner=$rc" | tee "$L/status"
exit 0
