# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned UniversalMac releases. Only download the user-selected Apple archive."""

import fcntl
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import zipfile
from contextlib import contextmanager
from pathlib import Path

RELEASES = json.loads(Path(__file__).with_name("releases.json").read_text())
CHUNK = 1024 * 1024


def release(build):
    for item in RELEASES:
        if item["buildid"] == build:
            return item
    raise ValueError("请选择列表中的系统版本。")


def verify(path, item, report):
    if path.stat().st_size != item["filesize"]:
        raise ValueError("镜像大小与所选版本不符。")
    report("正在校验完整镜像的 SHA-256…")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while data := source.read(4 * CHUNK):
            digest.update(data)
    if digest.hexdigest() != item["sha256sum"]:
        raise ValueError("镜像 SHA-256 校验失败，请重新下载。")


def downloaders():
    return [name for name in ("aria2c", "wget", "curl") if shutil.which(name)]


def arguments(name, url, path):
    if not url.startswith("https://updates.cdn-apple.com/"):
        raise ValueError("Apple 下载地址异常。")
    if name == "aria2c":
        return [name, "--no-conf", "--continue=true", "--auto-file-renaming=false",
                "--file-allocation=none", "--auto-save-interval=1", "--check-certificate=true",
                "--follow-metalink=false", "--follow-torrent=false", "--max-connection-per-server=8",
                "--split=8", "--min-split-size=16M", "--connect-timeout=20", "--timeout=45",
                "--max-tries=3", "--retry-wait=2", "--summary-interval=1", "--enable-color=false",
                "--show-console-readout=false", "--human-readable=false",
                "--dir=" + str(path.parent), "--out=" + path.name, url]
    if name == "wget":
        return [name, "--no-config", "--no-hsts", "--https-only", "--max-redirect=0", "--quiet",
                "--continue", "--timeout=45", "--tries=3", "--output-document=" + str(path), url]
    if name == "curl":
        return [name, "--disable", "--proto", "=https", "--fail", "--silent", "--retry", "2",
                "--connect-timeout", "20", "--speed-limit", "1", "--speed-time", "45",
                "--continue-at", "-", "--output", str(path), url]
    raise ValueError("请安装 aria2、wget 或 curl。")


def transfer(item, path, report, name):
    total = item["filesize"]
    label = "aria2" if name == "aria2c" else name

    def update(size):
        if size > total:
            raise ValueError("下载内容超过预期大小，请清除缓存后重试。")
        amount = f"{size / 1e6:.1f} MB" if size < 1e9 else f"{size / 1e9:.2f} GB"
        report(f"下载 {size * 100 / total:.1f}%   ·   {amount} / {total / 1e9:.2f} GB   ·   {label}")

    report(f"正在使用 {label} 连接 Apple…")
    command = arguments(name, item["url"], path)
    output = subprocess.PIPE if name == "aria2c" else subprocess.DEVNULL
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output,
                          stderr=subprocess.STDOUT, env=dict(os.environ, LC_ALL="C")) as child:
        try:
            if name == "aria2c":
                # Segments are written out of order. stat().st_size is not progress.
                for line in child.stdout:
                    match = re.search(rb"\[#[a-f0-9]+ (\d+)B/\d+B", line)
                    if match:
                        update(int(match[1]))
            else:
                while child.poll() is None:
                    try:
                        child.wait(timeout=0.6)
                    except subprocess.TimeoutExpired:
                        if path.exists():
                            update(path.stat().st_size)
            code = child.wait()
            if code or not path.exists() or path.stat().st_size != total:
                raise ValueError(f"{label} 下载中断（{code}），可点击继续下载。")
            update(total)
        except BaseException:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
            raise


def files(base, item):
    # The original sequential downloader used BUILD.ipsw. Keep its resume path.
    path = base / ".downloads" / (item["buildid"] + ".ipsw")
    return (path, path.with_suffix(".ipsw.aria2"), path.with_suffix(".ipsw.aria2__temp"),
            path.with_suffix(".serial.ipsw"))


def file_info(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise ValueError("缓存目录内有异常文件，请检查路径。")
    return info


def pending(base):
    if (base / ".downloads").is_symlink():
        return []
    result = []
    for item in RELEASES:
        try:
            records = [s for path in files(base, item) if (s := file_info(path))]
            if records:
                result.append(dict(version=item["version"], buildid=item["buildid"],
                                   bytes=sum(s.st_blocks * 512 for s in records)))
        except (ValueError, OSError):
            continue
    return result


@contextmanager
def cache_lock(base):
    cache = base / ".downloads"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if cache.is_symlink():
        raise ValueError("缓存目录不能是符号链接。")
    cache.mkdir(exist_ok=True, mode=0o700)
    fd = os.open(cache / "download.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("已有另一个安装正在进行。") from None
        yield cache
    finally:
        os.close(fd)


def clear_files(base, item):
    targets = [p for p in files(base, item) if file_info(p)]
    for path in targets:
        path.unlink(missing_ok=True)


def discard(base, item):
    with cache_lock(base):
        clear_files(base, item)
    return {"removed": item["buildid"]}


def download(item, base, report, install):
    with cache_lock(base) as cache:
        main, control, temporary, sequential = files(base, item)
        primary = file_info(main)
        alternate = file_info(sequential)
        segmented = any([file_info(control), file_info(temporary)])
        tools = downloaders()
        # A sparse aria2 file cannot be resumed by byte offset. Keep any
        # sequential fallback on its own path until it has been verified.
        path, info = main, primary
        if ((alternate and alternate.st_size == item["filesize"])
                or ("aria2c" not in tools and (segmented or alternate))):
            path, info = sequential, alternate
        complete = info and info.st_size == item["filesize"] and not (path == main and segmented)
        if not complete:
            if not tools:
                raise ValueError("请安装 aria2、wget 或 curl。")
            done = min(info.st_blocks * 512, info.st_size) if info else 0
            if shutil.disk_usage(cache).free < item["filesize"] - done:
                raise ValueError("可用空间不足以下载镜像，安装还需要额外空间。")
            transfer(item, path, report, tools[0])
        try:
            verify(path, item, report)
        except ValueError:
            path.unlink(missing_ok=True)
            raise
        result = install(path, item["arch"], item)
        clear_files(base, item)
        return result


def volumes(source, item):
    with zipfile.ZipFile(source) as archive:
        meta = archive.getinfo("BuildManifest.plist")
        if meta.file_size > 128 * CHUNK:
            raise ValueError("镜像清单异常。")
        manifest = plistlib.loads(archive.read(meta))
        if (manifest["ProductVersion"], manifest["ProductBuildVersion"]) != (item["version"], item["buildid"]):
            raise ValueError("安装清单与所选系统版本不匹配。")
        for identity in manifest["BuildIdentities"]:
            if identity["Info"]["DeviceClass"].lower() != "j313ap":
                continue
            names = [identity["Manifest"][key]["Info"]["Path"]
                     for key in ("OS", "Cryptex1,SystemOS", "Cryptex1,AppOS")]
            if len(set(names)) != 3 or any(Path(n).name != n or not archive.getinfo(n).file_size for n in names):
                raise ValueError("镜像中的系统卷不完整。")
            return names
    raise ValueError("没有匹配的 Mac 安装清单。")
