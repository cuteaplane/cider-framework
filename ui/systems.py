#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Import a user-selected macOS system into a new private, versioned directory."""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from contextlib import contextmanager

if __package__:
    from . import firmware, removal
    from .system_facts import _guest, UNKNOWN
else:
    import firmware
    import removal
    from system_facts import _guest, UNKNOWN

REPO = Path(__file__).resolve().parents[1]
CACHES = ("System/Library/dyld", "System/Cryptexes/OS/System/Library/dyld",
          "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
          "System/Library/Caches/com.apple.dyld")
ARCHES = {"x86_64": (0x01000007, ("x86_64h", "x86_64")), "arm64e": (0x0100000C, ("arm64e",))}


def library():
    override = os.getenv("CIDER_SYSTEMS_DIR")
    if override:
        if not Path(override).is_absolute() or not Path(override).parent.is_dir():
            raise ValueError("系统盘不可用，请重新选择安装位置。")
        return Path(override).resolve()
    data = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share")
    return (data / "cider-framework/systems").resolve()


def progress(message):
    print(message, file=sys.stderr, flush=True)


def header(root, name, size=16):
    file = (root / name).resolve()
    if not file.is_relative_to(root) or not file.is_file():
        return b""
    with file.open("rb") as src:
        return src.read(size)


def inspect(root, arch):
    root = root.resolve()
    cpu, variants = ARCHES[arch]
    data = header(root, "usr/lib/dyld", 4096)
    cpus = set()
    if data[:4] == b"\xcf\xfa\xed\xfe" and len(data) >= 32:
        cpus.add(struct.unpack_from("<I", data, 4)[0])
    elif data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") and len(data) >= 8:
        count = struct.unpack_from(">I", data, 4)[0]
        stride = 20 if data[3] == 0xbe else 32
        if 8 + count * stride <= len(data):
            cpus = {struct.unpack_from(">I", data, 8 + i * stride)[0] for i in range(count)}
    if cpu not in cpus:
        raise ValueError(f"未找到 {arch} 版 usr/lib/dyld，请检查架构和系统目录。")
    dirs = CACHES[:2] if arch == "arm64e" else CACHES
    if not any(header(root, f"{folder}/dyld_shared_cache_{variant}").rstrip(b"\0 ").endswith(variant.encode())
               for folder in dirs for variant in variants):
        raise ValueError(f"找不到匹配的 {arch} 共享缓存，请提供包含 Cryptex 的完整系统。")
    version, build = _guest(str(root))
    if UNKNOWN in (version, build):
        raise ValueError("没有有效的 SystemVersion.plist，请选择 macOS 根目录。")
    return dict(version=version, build=build, arch=arch, desktop=bool(header(root, "sbin/launchd")))


def tool(name):
    for path in (REPO / "build/host" / name, REPO / "libexec" / name):
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise ValueError(f"缺少 {name}，请安装完整的 Cider 软件包。")


def run(command, **kwargs):
    with subprocess.Popen(command, stdout=sys.stderr, **kwargs) as child:
        try:
            if child.wait():
                raise ValueError(f"{Path(command[0]).name} 失败，请检查安装源和可用空间。")
        except BaseException:
            if child.poll() is None:
                child.terminate()
            raise


@contextmanager
def mounted(image):
    if not Path("/dev/fuse").exists() or not shutil.which("fusermount3"):
        raise ValueError("读取 APFS 镜像需要 FUSE 3，也可以直接选择已合并的系统目录。")
    binary = tool("apfsroot")
    mount = Path(tempfile.mkdtemp(prefix="cider-apfs-"))
    child = None
    try:
        child = subprocess.Popen([binary, "-fullroot", "-hide-sep-shim", "-dev", image, "-mnt", mount],
                                 stdout=sys.stderr)
        for _ in range(600):
            if child.poll() is not None:
                raise ValueError("无法合并 APFS 卷，请检查镜像布局或选择已合并的目录。")
            if mount.is_mount():
                yield mount
                return
            time.sleep(0.1)
        raise ValueError("等待 APFS 只读挂载超时。")
    finally:
        if mount.is_mount():
            subprocess.run(["fusermount3", "-u", str(mount)], check=False)
        if child is not None and child.poll() is None:
            child.terminate()
            child.wait(timeout=10)
        # Never recursively remove a mount or any part of the source.
        mount.rmdir()


def copy_system(source, dest, arch):
    inspect(source, arch)
    progress("正在复制系统文件，保留原始目录…")
    dest.mkdir()
    entries = [p for p in source.iterdir() if not (arch == "x86_64" and p.name == "Users")]
    run(["cp", "-a", "--reflink=auto", "--no-preserve=ownership", "--", *entries, dest])
    if arch == "x86_64":
        for name in ("Users", "Library", "Applications", "opt", "cores", "Volumes"):
            path = dest / name
            if path.is_symlink():
                raise ValueError(f"无法使用符号链接作为桌面挂载点：{name}")
            path.mkdir(exist_ok=True)


def intel_ipsw(source, dest, item):
    system, os_image, app = firmware.volumes(source, item)
    progress("正在解包 macOS 系统卷…")
    run([tool("fwprep"), "extract", "-intel-ipsw", source, system, dest])
    # Only create links and mount points inside the newly extracted system.
    def directory(relative):
        path = dest
        for part in Path(relative).parts:
            path /= part
            if path.is_symlink():
                raise ValueError(f"安装目录不能是符号链接：{relative}")
            path.mkdir(exist_ok=True)
        return path

    def link(path, target):
        if path.is_symlink():
            path.unlink()
        if path.is_dir():
            path.rmdir()  # refuses non-empty directories
        path.symlink_to(target)

    preboot = directory("System/Volumes/Preboot/Cryptexes")
    cryptexes = directory("System/Cryptexes")
    for name, member in (("OS", os_image), ("App", app)):
        progress(f"正在解包 {name} Cryptex…")
        run([tool("fwprep"), "extract", "-intel-ipsw", source, member, preboot / name])
        link(cryptexes / name, "../Volumes/Preboot/Cryptexes/" + name)
    cache = directory("System/Library") / "dyld"
    if cache.is_symlink() or not cache.exists() or (cache.is_dir() and not any(cache.iterdir())):
        link(cache, "../Cryptexes/OS/System/Library/dyld")
    elif not any(header(dest, f"System/Library/dyld/dyld_shared_cache_{v}") for v in ARCHES["x86_64"][1]):
        raise ValueError("系统卷中的 dyld 目录已有内容，无法关联 Intel 共享缓存。")
    # The Intel launcher bind-mounts these Data volume mount points.
    for name in ("Users", "Library", "Applications", "opt", "cores", "Volumes", "private/var", "private/tmp"):
        directory(name)


def install(source, arch, item=None):
    if arch not in ARCHES or not source.is_absolute() or (item and item["arch"] != arch):
        raise ValueError("请选择有效的架构和本地绝对路径。")
    source = source.resolve(strict=True)
    base = library()
    if base.is_relative_to(source) or (not item and source.is_relative_to(base)):
        raise ValueError("安装源不能与 Cider 系统库重叠。")
    if not (source.is_file() or source.is_dir()):
        raise ValueError("请选择普通镜像文件或系统目录。")
    if not item and source.is_file() and source.suffix.lower() == ".ipsw":
        item = next((i for i in firmware.RELEASES if i["arch"] == arch
                     and i["filesize"] == source.stat().st_size), None)
        if not item:
            raise ValueError("此 IPSW 与目录中的版本不匹配，请使用在线安装。")
        firmware.verify(source, item, progress)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=base, prefix=".import-") as staging:
        stage = Path(staging)
        dest = stage / "root"
        progress("检查安装源…")
        if source.is_dir():
            copy_system(source, dest, arch)
        elif item and arch == "x86_64":
            intel_ipsw(source, dest, item)
        elif arch == "arm64e":
            if source.suffix.lower() != ".ipsw":
                raise ValueError("请选用 macOS 27.2.1 (26B131) 的 Mac IPSW。")
            progress("正在从 IPSW 准备 Apple 芯片版 macOS…")
            # fwprep's Mac device initializes Data directly; the required
            # -ikernel option is only executed for non-Mac devices.
            with source.open("rb") as stream:
                run([tool("fwprep"), "install", "-local-ipsw", "-device", "MacBookAir10,1",
                     "-firmware", stage / "media", "-root", dest, "-ikernel", "/usr/bin/false"],
                    stdin=stream)
        else:
            if header(source.parent, source.name, 36)[32:36] != b"NXSB":
                raise ValueError("请选择原始 APFS 容器镜像，或选择已合并的 macOS 目录。")
            with mounted(source) as mount:
                copy_system(mount, dest, arch)
        progress("核对系统版本、dyld 和共享缓存…")
        info = inspect(dest, arch)
        if item and (info["version"], info["build"]) != (item["version"], item["buildid"]):
            raise ValueError("解包后的版本与安装清单不符。")
        folder = base / (arch + "-" + uuid.uuid4().hex[:12])
        (stage / "system.json").write_text(json.dumps(info), encoding="utf-8")
        (stage / "state").mkdir(mode=0o700)
        if (stage / "media").exists():
            shutil.rmtree(stage / "media")
        stage.rename(folder)
        removal.remember(base)
        return dict(info, root=str(folder / "root"), state=str(folder / "state"))


def systems():
    for item in sorted(library().glob("*/system.json")):
        if item.parent.name.startswith(".") or item.is_symlink() or item.parent.is_symlink():
            continue
        try:
            info = json.loads(item.read_text(encoding="utf-8"))
            root = item.parent / "root"
            if root.is_symlink() or not isinstance(info, dict) or info.get("arch") not in ARCHES:
                continue
            yield dict(inspect(root, info["arch"]), root=str(root), state=str(item.parent / "state"))
        except (OSError, ValueError, RuntimeError, TypeError):
            continue


def cancel(*_):
    raise InterruptedError("安装已取消。")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", type=Path)
    commands = parser.add_subparsers(required=True, dest="action")
    commands.add_parser("list")
    commands.add_parser("download").add_argument("build")
    commands.add_parser("discard").add_argument("build")
    local = commands.add_parser("install")
    local.add_argument("arch", choices=ARCHES)
    local.add_argument("source", type=Path)
    args = parser.parse_args()
    if args.library:
        os.environ["CIDER_SYSTEMS_DIR"] = str(args.library)
    base = library()
    if args.action == "list":
        volume = next(p for p in (base, *base.parents) if p.exists())
        return dict(systems=list(systems()), releases=firmware.RELEASES, path=str(base),
                    free=shutil.disk_usage(volume).free, tools=firmware.downloaders(),
                    pending=firmware.pending(base),
                    canInstall=all(os.access(p, os.X_OK) for p in ("/usr/bin/pkexec", "/usr/bin/apt-get")))
    if args.action == "discard":
        return firmware.discard(base, firmware.release(args.build))
    if args.action == "download":
        return firmware.download(firmware.release(args.build), base, progress, install)
    return install(args.source, args.arch)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel)
    try:
        print(json.dumps(main()))
    except (ValueError, KeyError, RuntimeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        progress(str(exc))
        sys.exit(1)
