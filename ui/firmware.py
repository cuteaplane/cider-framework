# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned UniversalMac releases. Only download the user-selected Apple archive."""

import fcntl
import hashlib
import http.client
import json
from pathlib import Path
import plistlib
import shutil
import time
import urllib.request
import zipfile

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


def transfer(item, path, report):
    total = item["filesize"]
    offset = path.stat().st_size if path.exists() else 0
    if offset == total:
        return
    if offset > total:
        raise ValueError("本地缓存长度异常。")
    request = urllib.request.Request(item["url"], headers={"Range": f"bytes={offset}-"})
    with urllib.request.urlopen(request, timeout=45) as reply:
        if not reply.url.startswith("https://updates.cdn-apple.com/"):
            raise ValueError("Apple 下载地址异常。")
        if reply.status == 200:
            offset = 0
        elif reply.status != 206 or reply.headers.get("Content-Range") != f"bytes {offset}-{total-1}/{total}":
            raise ValueError("服务器返回的续传范围不匹配。")
        with path.open("ab" if offset else "wb") as target:
            last = 0
            while data := reply.read(CHUNK):
                offset += len(data)
                if offset > total:
                    raise ValueError("服务器返回的内容超过预期大小。")
                target.write(data)
                if time.monotonic() - last > 0.5 or offset == total:
                    report(f"下载 {offset * 100 / total:.1f}%   ·   {offset / 1e9:.2f} / {total / 1e9:.2f} GB")
                    last = time.monotonic()
    if offset != total:
        raise OSError("连接中断")


def download(item, base, report, install):
    cache = base / ".downloads"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if cache.is_symlink():
        raise ValueError("缓存目录不能是符号链接。")
    cache.mkdir(exist_ok=True, mode=0o700)
    path = cache / (item["buildid"] + ".ipsw")
    with (cache / "download.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("已有另一个安装正在进行。") from None
        if path.is_symlink():
            raise ValueError("缓存路径不能是符号链接。")
        size = path.stat().st_size if path.exists() else 0
        if shutil.disk_usage(cache).free < item["filesize"] - size:
            raise ValueError("可用空间不足以下载镜像，安装还需要额外空间。")
        for attempt in range(3):
            try:
                transfer(item, path, report)
                break
            except InterruptedError:
                raise
            except (OSError, http.client.HTTPException) as exc:
                if attempt == 2:
                    raise ValueError(f"下载中断，重新点击安装可续传。{exc}") from exc
                report("连接中断，正在重试…")
                time.sleep(2 ** attempt)
        try:
            verify(path, item, report)
        except ValueError:
            path.unlink(missing_ok=True)
            raise
        result = install(path, item["arch"], item)
        path.unlink(missing_ok=True)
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
