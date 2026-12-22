# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only macOS image and Linux host facts for the launcher overview."""
import os
import platform
import plistlib
import stat
from xml.parsers.expat import ExpatError

UNKNOWN, MISSING, LIMIT = "未识别", "—", 1 << 20
PLIST = ("System", "Library", "CoreServices", "SystemVersion.plist")

def _guest(root):
    try:
        base = os.path.realpath(root) if isinstance(root, str) and root else ""
        path = os.path.realpath(os.path.join(base, *PLIST)) if base else ""
        if not base or os.path.commonpath((base, path)) != base:
            return UNKNOWN, UNKNOWN
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > LIMIT:
                return UNKNOWN, UNKNOWN
            raw = f.read(LIMIT + 1)
        if len(raw) > LIMIT:
            return UNKNOWN, UNKNOWN
        info = plistlib.loads(raw)
        if not isinstance(info, dict):
            return UNKNOWN, UNKNOWN
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, plistlib.InvalidFileException, ExpatError):
        return UNKNOWN, UNKNOWN
    values = [info.get(k) for k in ("ProductVersion", "ProductBuildVersion")]
    return tuple(v.strip() if isinstance(v, str) and v.strip() else UNKNOWN for v in values)


def _cpu():
    model, threads = "", 0
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as f:
            for line in f:
                raw_key, _, value = line.partition(":")
                key, value = raw_key.strip(), " ".join(value.split())
                if key == "processor":
                    threads += 1
                elif key == "Processor" or key.lower() in ("model name", "hardware", "cpu model"):
                    model = model or value
    except OSError:
        pass
    if not model:
        return MISSING
    return f"{model} · {threads} 线程" if threads else model


def facts(root: str) -> dict:
    """Return short overview strings for the macOS image and Linux host."""
    guest, build = _guest(root)
    try:
        page = int(os.sysconf("SC_PAGE_SIZE"))
        total = int(os.sysconf("SC_PHYS_PAGES")) * page
    except (ValueError, OSError, AttributeError):
        page = total = 0
    memory = MISSING if total <= 0 else f"{total / (1 << 30):.1f} GiB" if total >= 1 << 30 else f"{total / (1 << 20):.0f} MiB"
    page_size = MISSING if page <= 0 else f"{page // 1024} KiB" if page % 1024 == 0 else f"{page} B"
    wayland = os.environ.get("WAYLAND_DISPLAY", "").strip()
    x11 = os.environ.get("DISPLAY", "").strip()
    session = os.environ.get("XDG_SESSION_TYPE", "").strip().lower()
    display = (f"Wayland · {wayland}" if wayland else "Wayland" if session == "wayland" else
               f"X11 · {x11}" if x11 else "X11" if session == "x11" else MISSING)
    release = platform.release().strip()
    return {
        "guest": guest, "build": build,
        "kernel": f"{platform.system().strip()} {release}".strip() or MISSING,
        "arch": platform.machine().strip() or MISSING, "cpu": _cpu(),
        "memory": memory, "display": display, "pageSize": page_size,
    }
