# SPDX-License-Identifier: GPL-3.0-or-later
"""Cider Framework launcher helper for the Quickshell UI.

``check`` emits one JSON line; ``restore`` prepares the repository's desktop
environment; ``run`` revalidates before executing the desktop script or CLI.
"""

from __future__ import annotations

import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

if __package__:
    from . import firmware, removal
else:
    import firmware, removal

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_KEYS = frozenset(
    (
        "mode",
        "arch",
        "sessionDir",
        "shareDir",
        "shareWritable",
        "rootDir",
        "runner",
        "stateDir",
        "resolution",
        "graphics",
        "command",
        "audio",
        "network",
        "battery",
        "components",
        "refreshHz",
        "windowTitle",
        "keepSession",
        "verbose",
        "timeoutMinutes",
        "profile",
        "seedDir",
        "screenScale",
        "renderScale",
    )
)
COMPONENTS = {
    "CIDER_PANEL_BIN",
    "CIDER_AUDIO_BIN",
    "CIDER_GPU_HOST",
    "CIDER_GPU_BUNDLE",
    "CIDER_AUDIO_HAL",
    "CIDER_IDROID_DNS_BIN",
}
DEFAULT_STAGE = "/tmp/cider-m3-ws/stage"
DEFAULT_GPU_DIR = Path("/tmp/cider-m3-ws/gpu-linux")
DEFAULT_AUDIO_HAL = "/tmp/cider-p2f-hal/iDroidAudio.driver"
PANEL_REL = "host/linux/panel/cider-panel-wayland"
AUDIO_REL = "host/linux/audio/cider-audio-linux"
RES_RE = re.compile(r"([1-9][0-9]{0,4})x([1-9][0-9]{0,4})")
STOP_GRACE = 5
# Guest framebuffers above this cannot pass kernel --panel or the panel client.
PANEL_MAX_WIDTH = 4096
PANEL_MAX_HEIGHT = 2160
# Guest EDID has one detailed timing with a 16-bit 10 kHz pixel clock.
EDID_MAX_PIXEL_CLOCK = 65535 * 10000
DEFAULT_PPI = 140
HIDPI_PPI = 280


def _executable(path):
    return isinstance(path, str) and bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _within(path, base):
    return Path(path).resolve().is_relative_to(Path(base).resolve())


def _infer_tool(runner, relative):
    if not isinstance(runner, str) or not runner:
        return None
    parent = os.path.dirname(runner)
    if os.path.basename(parent) == "bin" and (Path(parent).parent / "share/cider/build.txt").is_file():
        # Keep panel/audio paired with the installed runtime, even if a
        # headless package has no panel. Never borrow a stale build from /tmp.
        return os.path.join(parent, os.path.basename(relative))
    root = os.path.dirname(parent) if os.path.basename(parent) == "upstream" else parent
    candidate = os.path.join(root, relative)
    return candidate if os.path.basename(parent) == "upstream" or os.path.exists(candidate) else None


def _host_device_scale(config):
    dpr = config.get("screenScale", 1) if isinstance(config, dict) else 1
    if isinstance(dpr, bool) or not isinstance(dpr, (int, float)) or not math.isfinite(dpr):
        return 1.0
    return float(dpr)


def _resolution_size(config):
    resolution = config.get("resolution") if isinstance(config, dict) else None
    match = RES_RE.fullmatch(resolution) if isinstance(resolution, str) else None
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def display_metrics_for(config):
    """Logical/backing display layout and EDID refresh limit for the GUI."""
    dpr = _host_device_scale(config)
    explicit = config.get("renderScale", 0) if isinstance(config, dict) else 0
    auto = not (type(explicit) is int and 1 <= explicit <= 4)
    if auto:
        scale = 1 if dpr <= 1.01 else min(4, int(math.ceil(dpr - 0.01)))
    else:
        scale = explicit
    size = _resolution_size(config)
    width, height = size if size else (0, 0)
    # Automatic scaling falls back to native pixels when the backing would
    # exceed the guest attachment limit; explicit scales are validated by the
    # caller instead so the GUI can report the conflict.
    if (auto and size
            and (width * scale > PANEL_MAX_WIDTH or height * scale > PANEL_MAX_HEIGHT)):
        scale = 1
    backing_width, backing_height = width * scale, height * scale
    hidpi = scale > 1
    max_refresh = 0
    if backing_width and backing_height:
        slot = (backing_width + 464) * (backing_height + 34)
        if slot:
            max_refresh = EDID_MAX_PIXEL_CLOCK // slot
    refresh = config.get("refreshHz", 0) if isinstance(config, dict) else 0
    requested = refresh if type(refresh) is int and 15 <= refresh <= 240 else 0
    effective = requested
    limited = False
    if requested and max_refresh and requested > max_refresh:
        effective = 60 if max_refresh >= 60 else 30
        limited = effective != requested
    return {
        "logicalWidth": width,
        "logicalHeight": height,
        "backingWidth": backing_width,
        "backingHeight": backing_height,
        "scale": scale,
        "hidpi": hidpi,
        "ppi": HIDPI_PPI if hidpi else DEFAULT_PPI,
        "maxRefreshHz": max_refresh,
        "effectiveRefreshHz": effective,
        "refreshLimited": limited,
        "renderScaleAuto": auto,
    }


def display_scale_for(config):
    """Host devicePixelRatio/renderScale -> (guest backing scale, HiDPI mode)."""
    metrics = display_metrics_for(config)
    return metrics["scale"], metrics["hidpi"]


def _desktop_settings(config, issues):
    """Translate only UI-owned options; never pass arbitrary settings into env."""
    refresh = config.get("refreshHz", 0)
    timeout = config.get("timeoutMinutes", 0)
    if type(refresh) is not int or (refresh != 0 and not 15 <= refresh <= 240):
        issues.append("刷新率应为自动或 15–240 Hz")
    if type(timeout) is not int or timeout < 0:
        issues.append("自动停止时间应为非负整数")
    screen_scale = config.get("screenScale", 1)
    if (isinstance(screen_scale, bool) or not isinstance(screen_scale, (int, float))
            or not math.isfinite(screen_scale) or not 0.5 <= screen_scale <= 8):
        issues.append("显示缩放必须为 0.5 至 8")
    render_scale = config.get("renderScale", 0)
    if type(render_scale) is not int or not 0 <= render_scale <= 4:
        issues.append("渲染缩放应为自动(0)或 1–4 倍")
    display = display_metrics_for(config)
    if (type(render_scale) is int and render_scale > 0 and display["logicalWidth"]
            and (display["backingWidth"] > PANEL_MAX_WIDTH
                 or display["backingHeight"] > PANEL_MAX_HEIGHT)):
        issues.append(
            f"渲染缩放 {render_scale}× 超出显示上限 "
            f"{PANEL_MAX_WIDTH}x{PANEL_MAX_HEIGHT}"
        )
    guest_scale, hidpi = display["scale"], display["hidpi"]
    result = {
        "CIDER_REFRESH_HZ": str(refresh) if refresh else "",
        "CIDER_TIMEOUT": f"{timeout}m" if timeout else "",
        "CIDER_KEEP_SESSION": "1" if config.get("keepSession") or config.get("verbose") else "0",
        "CIDER_PANEL_STATS": "1" if config.get("verbose") else "0",
        "CIDER_GPU_VERBOSE": "1" if config.get("verbose") else "0",
        "CIDER_TITLE": config.get("windowTitle") or "Cider macOS Desktop",
        "CIDER_UI_SCALE": str(guest_scale),
        "CIDER_UI_HIDPI": "1" if hidpi else "0",
    }
    profile = config.get("profile")
    if profile:
        if profile != "MacBookPro16,2":
            issues.append("请选择受支持的 Intel 机型")
        result["CIDER_PLATFORM_PROFILE"] = profile
    seed = config.get("seedDir")
    if seed:
        if not os.path.isabs(seed):
            issues.append("种子目录必须是绝对路径")
        elif not all((Path(seed) / name).is_file() for name in ("identity", "registry.bin")):
            issues.append("种子目录缺少 identity 或 registry.bin")
        elif profile and not (Path(seed) / "platform").is_file():
            issues.append("指定机型时种子目录必须包含 platform")
        result["CIDER_IDROID_SEED"] = seed
    for key, path in config.get("components", {}).items():
        if key not in COMPONENTS or not isinstance(path, str) or not os.path.isabs(path):
            issues.append(f"组件路径无效: {key}")
        else:
            result[key] = path
    return result


def restore_device(config, env):
    """Offer the repository's restore workflow only for its own mount and build."""
    if not isinstance(config, dict) or config.get("mode") != "desktop":
        return ""
    root = Path(env.get("CIDER_FULLROOT") or "/tmp/mnt/fullroot")
    build = Path(env.get("CIDER_PORTS_BUILD_DIR") or "/tmp/cider-ports-build")
    if config.get("rootDir") != str(root) or config.get("runner") != str(build / "upstream/cider"):
        return ""
    if not root.is_absolute() or not build.is_absolute() or _within(build, root):
        return ""
    # Never mount over an extracted image or follow a redirected mountpoint.
    if root.is_symlink():
        return ""
    if not root.is_mount():
        try:
            if root.exists() and (not root.is_dir() or any(root.iterdir())):
                return ""
        except OSError:
            return ""
    elif _executable(config["runner"]) and (
        config.get("graphics") == "direct" or env.get("CIDER_PANEL_BIN")
        or config.get("components", {}).get("CIDER_PANEL_BIN") or _executable(str(build / PANEL_REL))
    ):
        return ""
    device = env.get("CIDER_APFS_DEV") or "/dev/nvme0n1p5"
    return device if os.access(device, os.R_OK) else ""


def runtime_defaults(config, repo=REPO_ROOT):
    """Repair only known defaults. Never replace an arbitrary configured path."""
    changes = {}
    if not isinstance(config, dict):
        return changes
    legacy = "/tmp/cider-ports-build/"
    installed = repo / "bin/cider"
    if (repo / "share/cider/build.txt").is_file() and _executable(str(installed)):
        if config.get("runner") in ("", legacy + "upstream/cider"):
            changes["runner"] = str(installed)
        components = config.get("components")
        if isinstance(components, dict):
            clean = components.copy()
            for key, relative in (("CIDER_PANEL_BIN", PANEL_REL), ("CIDER_AUDIO_BIN", AUDIO_REL)):
                if clean.get(key) == legacy + relative:
                    del clean[key]
            if clean != components:
                changes["components"] = clean

    # NTFS cannot reliably copy up or whiteout files in the desktop overlay.
    # Only redirect empty, automatically assigned state for a managed Intel root.
    root = config.get("rootDir")
    if (config.get("mode") == "desktop" and config.get("arch", "x86_64") == "x86_64"
            and isinstance(root, str) and os.path.isabs(root) and Path(root).name == "root"):
        folder = Path(root).parent
        state = folder / "state"
        if (config.get("stateDir") == str(state) and removal.SYSTEM.fullmatch(folder.name)
                and (folder / "system.json").is_file() and state.is_dir() and not state.is_symlink()
                and firmware.filesystem_type(state) in firmware.NON_NATIVE):
            try:
                if not any(state.iterdir()):
                    changes["stateDir"] = str(removal.local_state(folder))
            except OSError:
                pass
    return changes


def prepare(config, environ=None, repo_root=None):
    """Validate config once and build the command, environment and preview."""
    env = dict(os.environ if environ is None else environ)
    repo = Path(REPO_ROOT if repo_root is None else repo_root).resolve()
    if not isinstance(config, dict):
        return ["配置必须是 JSON 对象"], "", None, None
    issues = [f"未知配置项: {key}" for key in config if key not in CONFIG_KEYS]
    mode, root, runner = config.get("mode"), config.get("rootDir"), config.get("runner")
    state = config.get("stateDir") if mode == "desktop" else None
    arch = config.get("arch", "x86_64")
    session = config.get("sessionDir") or ""
    if arch not in ("x86_64", "arm64e"):
        return [*issues, "架构必须为 x86_64 或 arm64e"], "", None, env
    if mode == "desktop" and arch == "arm64e" and session:
        return [*issues, "ARM64e 桌面需要完整系统目录，不能复用 CLI 会话"], "", None, env
    # Sharing is session-only. Never inherit a mount or writable permission.
    env.pop("CIDER_SHARE_DIR", None)
    env.pop("CIDER_SHARE_WRITE", None)
    share = config.get("shareDir", "")
    writable = config.get("shareWritable", False)
    if type(writable) is not bool or not isinstance(share, str):
        return [*issues, "无效的共享设置"], "", None, env
    if share:
        if arch != "x86_64" or session:
            return [*issues, "共享目录仅供 Intel 系统使用"], "", None, env
        folder = Path(share)
        if not folder.is_absolute() or not folder.is_dir() or folder.is_symlink():
            return [*issues, "请选择本机的真实目录进行共享"], "", None, env
        folder = folder.resolve()
        protected = [root, state, env.get("CIDER_STAGE_DIR") or DEFAULT_STAGE]
        if Path.home().is_relative_to(folder) or any(
            isinstance(path, str) and path and (_within(folder, path) or _within(path, folder))
            for path in protected
        ):
            return [*issues, "请选择单独的共享目录，不能共享整个主目录、系统根或状态目录"], "", None, env
        if not os.access(folder, os.R_OK | os.X_OK | (os.W_OK if writable else 0)):
            return [*issues, "共享目录权限不足"], "", None, env
        share = str(folder)
    if session and mode != "cli":
        return [*issues, "现成会话目录仅用于 CLI"], "", None, env
    if mode not in ("desktop", "cli"):
        issues.append("模式必须为 desktop 或 cli")
    paths = [(("会话目录", session) if session else ("根目录", root)),
             ("运行器", runner)] + ([("状态目录", state)] if mode == "desktop" else [])
    for label, value in paths:
        if not isinstance(value, str) or not value:
            issues.append(f"{label}不能为空")
        elif not os.path.isabs(value):
            issues.append(f"{label}必须是绝对路径")
    if session and isinstance(session, str) and os.path.isabs(session):
        # Reuse the caller's existing prepared session. The Cider runner owns
        # the authoritative root/lock/permission validation. No new overlay,
        # cache probing, copying, or Intel preparation here.
        session_path = Path(session)
        if (session_path.is_symlink() or not session_path.is_dir()
                or (session_path / "root").is_symlink()
                or not (session_path / "root").is_dir()):
            issues.append(f"会话目录缺少独立 root/ 或使用了符号链接: {session}")
    if not session and isinstance(root, str) and os.path.isabs(root):
        if not os.path.isdir(root):
            issues.append(f"根目录不存在或不是目录: {root}")
        elif mode == "cli" and not os.path.isfile(f"{root}/usr/lib/dyld"):
            issues.append(f"根目录不是有效的 macOS 用户态根（缺少 usr/lib/dyld）: {root}")
        elif mode == "desktop" and not (
            os.path.isfile(f"{root}/sbin/launchd") and (
                os.path.isdir(f"{root}/System/Library/dyld")
                or (arch == "arm64e" and os.path.isdir(f"{root}/System/Cryptexes/OS/System/Library/dyld"))
            )
        ):
            issues.append(
                f"根目录不是有效的 macOS 桌面根（缺少 System/Library/dyld 或 sbin/launchd）: {root}"
            )
    if isinstance(runner, str) and os.path.isabs(runner) and not _executable(runner):
        issues.append(f"运行器不存在或不可执行: {runner}")

    if mode == "cli":
        command = config.get("command")
        try:
            guest = shlex.split(command) if isinstance(command, str) else []
        except ValueError:
            return ["命令无法解析，请检查引号和转义字符", *issues], "", None, env
        if not guest:
            return ["命令不能为空", *issues], "", None, env
        if not guest[0].startswith("/"):
            return ["请使用 macOS 程序的绝对路径", *issues], "", None, env
        cmd = None
        arch_args = ["--arch", "arm64e"] if arch == "arm64e" else []
        if isinstance(runner, str) and isinstance(session, str) and session:
            cmd = [runner, *arch_args, "--session-dir", session, "--dyld", "--", *guest]
        elif isinstance(runner, str) and isinstance(root, str):
            if os.path.ismount(root) or share:
                # The legacy --root mirror would copy a whole FUSE volume into
                # /tmp. Use the same private overlay model as the desktop.
                if shutil.which("bwrap", path=env.get("PATH")) is None:
                    issues.append("挂载的 macOS 根目录需要 bubblewrap 才能创建临时写入层")
                session = "/run/cider-cli"
                cmd = [
                    "bwrap", "--die-with-parent", "--unshare-user", "--uid", "0", "--gid", "0",
                    "--unshare-pid", "--unshare-net", "--ro-bind", "/", "/", "--proc", "/proc",
                    "--dev", "/dev", "--tmpfs", "/run", "--perms", "0700", "--dir", session,
                    "--overlay-src", root, "--tmp-overlay", f"{session}/root",
                    "--tmpfs", f"{session}/root/Users",
                    *(["--bind" if writable else "--ro-bind", share, f"{session}/root/Users/Shared/Cider"]
                      if share else []),
                    runner, *arch_args, "--session-dir", session, "--dyld", "--", *guest,
                ]
            else:
                cmd = [runner, *arch_args, "--root", root, "--dyld", "--", *guest]
        return issues, shlex.join(cmd) if cmd else "", cmd, env
    if mode != "desktop":
        return issues, "", None, None
    if env.get("CIDER_UI_DISPLAY"):
        env["WAYLAND_DISPLAY"] = env["CIDER_UI_DISPLAY"]
        env.pop("WAYLAND_SOCKET", None)
        env["CIDER_HEADLESS"] = "0"

    resolution = config.get("resolution")
    match = RES_RE.fullmatch(resolution) if isinstance(resolution, str) else None
    width = height = None
    if match:
        width, height = match.groups()
        if not (320 <= int(width) <= 7680 and 200 <= int(height) <= 4320):
            issues.append("分辨率超出范围，请在桌面选项中设置 320x200 至 7680x4320")
    else:
        issues.append(
            "分辨率必须是字符串"
            if not isinstance(resolution, str)
            else f"分辨率格式无效（应为 宽x高，如 1440x900）: {resolution}"
        )
    graphics = config.get("graphics")
    if graphics not in ("panel", "gpu", "direct"):
        issues.append("图形模式必须为 panel、gpu 或 direct")
    for key, label in (
        ("audio", "音频"),
        ("network", "网络"),
        ("battery", "电池"),
        ("verbose", "详细日志"),
        ("keepSession", "保留会话"),
    ):
        if type(config.get(key, False)) is not bool:
            issues.append(f"{label}开关必须是布尔值")

    overrides = {
        "CIDER_FULLROOT": root,
        "CIDER_BIN": runner,
        "CIDER_STATE_DIR": state,
        "CIDER_WIDTH": width,
        "CIDER_HEIGHT": height,
        "CIDER_GPU": "1" if graphics in ("gpu", "direct") else "0",
        "CIDER_GPU_DIRECT": "1" if graphics == "direct" else "0",
        "CIDER_NET": "1" if config.get("network") is True else "0",
        "CIDER_AUDIO": "1" if config.get("audio") is True else "0",
        "CIDER_BATTERY": "1" if config.get("battery") is True else "0",
    }
    if share:
        overrides["CIDER_SHARE_DIR"] = share
        overrides["CIDER_SHARE_WRITE"] = "1" if writable else "0"
    overrides = {key: value for key, value in overrides.items() if isinstance(value, str) and value}
    overrides.update(_desktop_settings(config, issues))
    for variable, relative in (("CIDER_PANEL_BIN", PANEL_REL), ("CIDER_AUDIO_BIN", AUDIO_REL)):
        value = overrides.get(variable) or env.get(variable) or _infer_tool(runner, relative)
        if value:
            overrides[variable] = value
    env.update(overrides)
    if arch == "arm64e":
        return arm_desktop(config, repo, env, issues)
    script = repo / "scripts" / "run-macos-desktop.sh"
    preview = shlex.join(["env", *(f"{key}={value}" for key, value in overrides.items()), str(script)])

    for label, directory in (("状态目录", state), ("暂存目录", env.get("CIDER_STAGE_DIR") or DEFAULT_STAGE)):
        if not isinstance(directory, str) or not directory:
            continue
        if os.path.lexists(directory) and not os.path.isdir(directory):
            issues.append(f"{label}不是可用目录: {directory}")
        elif isinstance(root, str) and os.path.isabs(root) and _within(directory, root):
            issues.append(f"{label}不能位于 macOS 根目录内: {directory}")
    if not _executable(str(script)):
        issues.append(f"桌面启动脚本不存在或不可执行: {script}")
    if shutil.which("bwrap", path=env.get("PATH")) is None:
        issues.append("未找到 bwrap（桌面模式需要 bubblewrap）")
    if graphics in ("panel", "gpu") and env.get("CIDER_HEADLESS") != "1":
        panel = env.get("CIDER_PANEL_BIN") or f"/tmp/cider-ports-build/{PANEL_REL}"
        if not _executable(panel):
            issues.append(f"未找到可执行的 Wayland 面板: {panel}")
    if graphics in ("gpu", "direct"):
        gpu_dir = Path(env.get("CIDER_GPU_LINUX_OUT") or DEFAULT_GPU_DIR)
        local_gpu = repo / "build/gpu-linux"
        if (not env.get("CIDER_GPU_LINUX_OUT") and not _executable(str(gpu_dir / "bin/gpu-host"))
                and _executable(str(local_gpu / "bin/gpu-host"))):
            gpu_dir = local_gpu
        gpu_host = env.get("CIDER_GPU_HOST") or str(gpu_dir / "bin/gpu-host")
        if not _executable(gpu_host):
            issues.append(f"未找到可执行 GPU 宿主程序: {gpu_host}")
        gpu_bundle = env.get("CIDER_GPU_BUNDLE") or str(gpu_dir / "reims-graphics.bundle")
        if not os.path.isfile(f"{gpu_bundle}/Contents/MacOS/reims-graphics"):
            issues.append(f"未找到 GPU 资源包: {gpu_bundle}")
    if config.get("audio") is True:
        audio_bin = env.get("CIDER_AUDIO_BIN") or f"/tmp/cider-ports-build/{AUDIO_REL}"
        if not _executable(audio_bin):
            issues.append(f"未找到可执行的音频后端: {audio_bin}")
        audio_hal = env.get("CIDER_AUDIO_HAL") or DEFAULT_AUDIO_HAL
        if not os.path.isdir(audio_hal):
            issues.append(f"未找到 iDroidAudio 驱动目录: {audio_hal}")
    if config.get("network") is True:
        dns = env.get("CIDER_IDROID_DNS_BIN") or str(repo / "build" / "guest-dns" / "idroid-dns-x86_64")
        if not _executable(dns) and "CIDER_IDROID_DNS_BIN" in config.get("components", {}):
            issues.append(f"指定的 DNS 桥不存在或不可执行: {dns}")
        elif not _executable(dns) and isinstance(root, str) and _within(dns, root):
            issues.append("不能在 macOS 根目录内构建 DNS 桥")
        elif not _executable(dns) and not _executable(str(repo / "scripts" / "build-idroid-dns-x86_64.sh")):
            issues.append(f"未找到 idroid-dns，且无法自动构建: {dns}")
    return issues, preview, [str(script)], env


def arm_desktop(config, repo, env, issues):
    script = repo / "scripts/run-macos27-arm64e-desktop.sh"
    if not _executable(str(script)) or not shutil.which("bwrap", path=env.get("PATH")):
        issues.append("ARM64e 桌面需要桌面脚本及 bubblewrap")
    host = env.get("CIDER_GPU_HOST") or str(repo / "build/gpu-linux/bin/gpu-host")
    bundle = env.get("CIDER_ARM64E_BUNDLE") or env.get("CIDER_GPU_BUNDLE", "")
    if (not os.path.isabs(host) or not os.path.isabs(bundle) or not _executable(host)
            or not os.path.isfile(os.path.join(bundle, "Contents/MacOS/reims-graphics"))):
        issues.append("ARM64e 桌面需要 GPU 宿主程序与 ARM 图形资源包，请在运行环境中选择，或切换到命令行")
    if config.get("audio") or config.get("battery"):
        issues.append("此版 ARM64e 桌面暂不支持音频和电池桥")
    if issues:
        return issues, "", None, env
    # The ARM launcher owns its temporary overlay. Never pass it the Intel state tree.
    env.pop("CIDER_STATE_DIR", None)
    env["CIDER_ARM64E_BUNDLE"] = bundle
    cmd = [str(script), "--root", config["rootDir"], "--cider", config["runner"],
           "--gpu", host, "--gpu-direct", "--panel-size", config["resolution"],
           "--timeout", str(config.get("timeoutMinutes", 0) * 60)]
    if config.get("refreshHz"):
        cmd.extend(["--refresh", str(config["refreshHz"])])
    if config.get("network"):
        cmd.append("--net")
    return [], shlex.join(cmd), cmd, env


def _run_process(cmd, env):
    # The desktop script waits on bwrap and has its own EXIT cleanup. Signal the
    # entire launch group so neither that wait nor a guest child can outlive Stop.
    proc = None
    stopping = False

    def send(signum):
        try:
            os.killpg(proc.pid, signum)
        except ProcessLookupError:
            pass

    def stop(signum, frame):
        nonlocal stopping
        if not stopping:
            stopping = True
            if proc is not None:
                send(signal.SIGTERM)
                signal.alarm(STOP_GRACE)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, lambda *_: send(signal.SIGKILL))
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, env=env, start_new_session=True)
    if stopping:
        send(signal.SIGTERM)
        signal.alarm(STOP_GRACE)
    rc = proc.wait()
    signal.alarm(0)
    if stopping:
        send(signal.SIGKILL)
    return 128 - rc if rc < 0 else rc


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "restore", "run"):
        print("用法: launcher.py check|restore|run <json-string>", file=sys.stderr)
        return 2
    config = None
    changes = {}
    try:
        config = json.loads(sys.argv[2])
    except json.JSONDecodeError as exc:
        issues, preview = [f"配置 JSON 无效: {exc}"], ""
    else:
        changes = runtime_defaults(config)
        if changes:
            config.update(changes)
        issues, preview, cmd, env = prepare(config)
    if sys.argv[1] == "check":
        from system_facts import facts

        root = config.get("rootDir") if isinstance(config, dict) else None
        details = facts(root if isinstance(root, str) and os.path.isabs(root) else "")
        device = restore_device(config, os.environ) if issues else ""
        display = display_metrics_for(config)
        print(json.dumps({"issues": issues, "preview": preview, "defaults": changes, "facts": details,
                          "restoreDevice": device, "guestScale": display["scale"],
                          "display": display}))
        return 0
    if sys.argv[1] == "restore" and restore_device(config, os.environ):
        # Restore only the standard, environment-selected paths. Never feed
        # editable component outputs to the build or install stages.
        return _run_process([str(REPO_ROOT / "scripts/restore-dev-env.sh")], os.environ)
    if issues:
        for issue in issues:
            print(f"错误: {issue}", file=sys.stderr)
        return 2
    if sys.argv[1] == "restore":
        return 0
    try:
        with removal.session(config.get("rootDir")):
            return _run_process(cmd, env)
    except BlockingIOError:
        print("系统库正在清理，请稍后再试。", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"错误: 无法执行: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
