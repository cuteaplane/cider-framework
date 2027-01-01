#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Find and remove only this user's Cider installations, never a library tree."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys

SYSTEM = re.compile(r"(x86_64|arm64e)-[0-9a-f]{12}")
DIR_FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def default_library():
    return Path.home() / ".local/share/cider-framework/systems"


def local_state(folder):
    key = hashlib.sha256(os.fsencode(folder.resolve())).hexdigest()
    return Path.home() / ".local/state/cider-framework/desktops" / key


def index():
    # APT does not inherit the user's XDG paths. Keep a per-user record of
    # alternate libraries even after the launcher switches back to the default.
    return Path.home() / ".local/state/cider-framework/libraries"


def remember(base):
    if base == default_library():
        return
    try:
        index().mkdir(mode=0o700, parents=True, exist_ok=True)
        key = hashlib.sha256(os.fsencode(base)).hexdigest()
        with (index() / key).open("x", encoding="utf-8") as out:
            json.dump(str(base), out)
    except FileExistsError:
        pass
    except OSError as exc:
        print(f"Cider: cannot record library for removal: {exc}", file=sys.stderr)


def read_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        st = os.fstat(file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 65536:
            raise ValueError("not a private Cider record")
        return json.loads(file.read(65537))


def libraries():
    yield default_library()
    # Also cover custom libraries selected before the index was introduced.
    try:
        config = read_json(Path.home() / ".config/cider-framework/launcher.json")
        if isinstance(config, dict) and isinstance(config.get("libraryDir"), str):
            path = Path(config["libraryDir"])
            if path.is_absolute() and path.name == "Cider Systems":
                yield path
    except (OSError, ValueError):
        pass
    for entry in index().glob("*"):
        try:
            path = Path(read_json(entry))
            if path.is_absolute() and hashlib.sha256(os.fsencode(path)).hexdigest() == entry.name:
                yield path
        except (OSError, ValueError, TypeError):
            continue


@contextmanager
def locked(folder, exclusive=False):
    fd = os.open(folder, DIR_FLAGS)
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def session(root):
    folder = Path(root).parent if root else None
    if folder and SYSTEM.fullmatch(folder.name) and (folder / "system.json").is_file():
        with locked(folder):
            yield
    else:
        yield


def mountpoints():
    with open("/proc/self/mountinfo", "rb") as table:
        for line in table:
            raw = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), line.split()[4])
            yield Path(os.fsdecode(raw))


def candidate(folder, mounts):
    match = SYSTEM.fullmatch(folder.name)
    if not match or folder.is_symlink() or any(m.is_relative_to(folder) for m in mounts):
        return None
    parts = [folder, folder / "root", folder / "state"]
    if (folder / ".root.cider-view").exists():
        parts.append(folder / ".root.cider-view")
    local = local_state(folder)
    has_local = local.exists() or local.is_symlink()
    if has_local:
        data = local / "cider-desktop-data"
        marker = data / ".cider-managed"
        if (local.is_symlink() or local.parent.is_symlink() or data.is_symlink()
                or marker.is_symlink() or not marker.is_file()
                or any(m.is_relative_to(local.resolve()) for m in mounts)
                or set(os.listdir(local)) - {"cider-desktop-data", ".cider-desktop.lock"}):
            return None
        parts.extend([local, data])
    stats = [p.lstat() for p in parts]
    if any(s.st_uid != os.getuid() or not stat.S_ISDIR(s.st_mode) for s in stats):
        return None
    if set(os.listdir(folder)) - {"system.json", "root", "state", ".root.cider-view"}:
        return None
    info = read_json(folder / "system.json")
    if (not isinstance(info, dict) or info.get("arch") != match[1]
            or not all(isinstance(info.get(k), str) and info[k] for k in ("version", "build"))
            or not (folder / "root/usr/lib/dyld").is_file()):
        return None
    return [(s.st_dev, s.st_ino) for s in stats], has_local


def inventory():
    found = {}
    mounts = list(mountpoints())
    for base in libraries():
        try:
            if base.is_symlink():
                continue
            base = base.resolve(strict=True)
            for path in base.iterdir():
                try:
                    identity = candidate(path, mounts)
                    if identity:
                        with locked(path, exclusive=True):
                            found[str(path)] = identity
                except (OSError, ValueError):
                    continue
        except (OSError, ValueError, RuntimeError):
            continue
    return found


def token(found):
    return hashlib.sha256(json.dumps(found, sort_keys=True).encode()).hexdigest()


def writable_tree(fd):
    # Overlay work/work can have mode 000. Make children traversable before
    # fwalk descends, using pinned directory handles and never following links.
    for _, dirs, _, sub in os.fwalk(".", dir_fd=fd, follow_symlinks=False):
        for name in dirs:
            mode = os.stat(name, dir_fd=sub, follow_symlinks=False).st_mode
            if not stat.S_ISDIR(mode) or mode & stat.S_IRWXU == stat.S_IRWXU:
                continue
            child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=sub)
            try:
                os.chmod(f"/proc/self/fd/{child}", stat.S_IMODE(mode) | stat.S_IRWXU)
            finally:
                os.close(child)


def remove(found, expected):
    if token(found) != expected or not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError("system list changed or safe deletion unavailable")
    for name, identity in found.items():
        path = Path(name)
        directories, has_local = identity
        with locked(path, exclusive=True) as fd:
            st = os.fstat(fd)
            if ((st.st_dev, st.st_ino) != directories[0]
                    or candidate(path, list(mountpoints())) != identity):
                raise ValueError("system changed during removal")
            writable_tree(fd)
            if has_local:
                local = local_state(path)
                with locked(local, exclusive=True) as local_fd:
                    writable_tree(local_fd)
                    shutil.rmtree(local)
            for child in ("state", "root", ".root.cider-view"):
                if child in os.listdir(fd):
                    shutil.rmtree(child, dir_fd=fd)
            os.unlink("system.json", dir_fd=fd)
            path.rmdir()


if __name__ == "__main__":
    if os.geteuid() == 0 or os.geteuid() != os.getuid():
        sys.exit("Cider: refusing privileged removal")
    try:
        items = inventory()
        if sys.argv[1:] == ["plan"]:
            if items:
                print(len(items), token(items))
        elif len(sys.argv) == 3 and sys.argv[1] == "delete":
            remove(items, sys.argv[2])
        else:
            sys.exit(2)
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit(f"Cider: cleanup incomplete: {exc}")
