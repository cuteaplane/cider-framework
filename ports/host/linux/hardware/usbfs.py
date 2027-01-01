# SPDX-License-Identifier: GPL-3.0-or-later
"""Synchronous Linux usbfs transfers for one explicitly selected interface."""
import ctypes
import fcntl
import os
from pathlib import Path
import re
import select
import threading
import stat
import struct

SYS = Path("/sys/bus/usb/devices")
LIMIT = 16384

# linux/usbdevice_fs.h, x86_64 _IOWR('U', nr, struct usbdevfs_*transfer).
CONTROL = 0xc0185500
BULK = 0xc0185502
CLAIM = 0x8004550f
CTRL_ARGS = struct.Struct("@BBHHHIP")
BULK_ARGS = struct.Struct("@IIIP")
assert CTRL_ARGS.size == BULK_ARGS.size == 24


def number(path, base=10):
    return int(path.read_text().strip(), base)


def interfaces(root=SYS):
    for node in sorted(root.glob("*:*")):
        device = root / node.name.split(":")[0]
        try:
            if number(node / "bInterfaceClass", 16) == 9:  # hub
                continue
            bus = number(device / "busnum")
            dev = number(device / "devnum")
            index = number(node / "bInterfaceNumber", 16)
            endpoints = {number(ep / "bEndpointAddress", 16): (ep / "type").read_text().strip()
                         for ep in node.glob("ep_*")}
            yield dict(id=f"{bus:03}:{dev:03}:{index}", interface=index,
                       vendor=number(device / "idVendor", 16), product=number(device / "idProduct", 16),
                       driver=(node / "driver").resolve().name if (node / "driver").is_symlink() else None,
                       endpoints=endpoints)
        except FileNotFoundError:
            continue  # removed during enumeration


def transfer(fd, info, args):
    # Numeric fields accept 0x prefixes. IN takes a byte count, OUT hex bytes.
    if len(args) == 3 and args[0] == "transfer":
        ep = int(args[1], 0)
        if info["endpoints"].get(ep) not in ("Bulk", "Interrupt"):
            raise ValueError("endpoint outside selected interface or unsupported type")
        incoming = ep & 0x80
        request = BULK
    elif len(args) == 5 and args[0] == "control":
        kind, code, value = (int(v, 0) for v in args[1:4])
        # Only class/vendor requests addressed to the claimed interface.
        if kind not in (0x21, 0x41, 0xa1, 0xc1) or not 0 <= code <= 255 or not 0 <= value <= 65535:
            raise ValueError("invalid interface control request")
        incoming = kind & 0x80
        request = CONTROL
    else:
        raise ValueError("usb transfer EP LENGTH|HEX or usb control TYPE REQUEST VALUE LENGTH|HEX")
    payload = b"" if incoming or args[-1] == "-" else bytes.fromhex(args[-1])
    size = int(args[-1], 0) if incoming else len(payload)
    if not 0 <= size <= LIMIT:
        raise ValueError("transfer exceeds 16 KiB")
    data = ctypes.create_string_buffer(payload, max(1, size))
    ptr = ctypes.addressof(data)
    if request == BULK:
        buf = BULK_ARGS.pack(ep, size, 1000, ptr)
    else:
        buf = CTRL_ARGS.pack(kind, code, value, info["interface"], size, 1000, ptr)
    count = fcntl.ioctl(fd, request, bytearray(buf))
    return {"count": count, "hex": data.raw[:count].hex() if incoming else ""}


class UsbInterface:
    def __init__(self, selector):
        if not re.fullmatch(r"[0-9]{3}:[0-9]{3}:[0-9]{1,3}", selector):
            raise ValueError("expected BUS:DEVICE:INTERFACE, see --list-usb")
        self.info = next((i for i in interfaces() if i["id"] == selector), None)
        if self.info is None:
            raise ValueError("USB interface not present")
        if self.info["driver"]:
            raise ValueError("USB interface already managed by " + self.info["driver"])
        bus, device, _ = selector.split(":")
        fd = os.open(f"/dev/bus/usb/{bus}/{device}", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISCHR(st.st_mode) or os.major(st.st_rdev) != 189 or
                    os.minor(st.st_rdev) != (int(bus) - 1) * 128 + int(device) - 1):
                raise ValueError("unexpected usbfs device")
            if self.info not in interfaces():
                raise ValueError("USB device changed during selection")
            fcntl.ioctl(fd, CLAIM, struct.pack("@I", self.info["interface"]))
        except Exception:
            os.close(fd)
            raise
        self.fd = fd

    def command(self, args):
        return transfer(self.fd, self.info, args) if args else self.info


class SelectedUsb:
    """Track the selected physical port without transferring a claim to a different device."""
    def __init__(self, selector, root=SYS):
        self.lock = threading.Lock()
        bus, dev, interface = map(int, selector.split(":"))
        self.interface = interface
        self.port = None
        for port in root.glob("*-*"):
            if ":" in port.name:
                continue
            try:
                if number(port / "busnum") == bus and number(port / "devnum") == dev:
                    self.port = port
                    break
            except OSError:
                continue
        if self.port is None:
            raise ValueError("USB port disappeared")
        self.identity = self._identity()
        self.device = UsbInterface(selector)
        self.endpoints = self.device.info["endpoints"]
        if not self._same_device(self.device):
            os.close(self.device.fd)
            raise ValueError("USB device changed during initial claim")

    def _identity(self):
        # Kept in host memory only. A replacement without a serial is never auto-claimed.
        serial = self.port / "serial"
        return (number(self.port / "idVendor", 16), number(self.port / "idProduct", 16),
                serial.read_bytes().strip() if serial.exists() else b"")

    def _selector(self):
        bus, dev = number(self.port / "busnum"), number(self.port / "devnum")
        return f"{bus:03}:{dev:03}:{self.interface}"

    def _same_device(self, device):
        try:
            return (self._selector() == device.info["id"] and self._identity() == self.identity and
                    device.info["endpoints"] == self.endpoints and
                    (device.info["vendor"], device.info["product"]) == self.identity[:2])
        except (OSError, ValueError):
            return False

    def refresh(self):
        with self.lock:
            if self.device:
                poller = select.poll()
                poller.register(self.device.fd, 0)  # HUP/ERR even with an empty event mask
                if not poller.poll(0) and self._same_device(self.device):
                    return self.device.info["id"]
                os.close(self.device.fd)
                self.device = None
            if not self.identity[2]:
                return None
            try:
                if self._identity() != self.identity:
                    return None
                candidate = UsbInterface(self._selector())
            except (OSError, ValueError):
                return None
            if not self._same_device(candidate):
                os.close(candidate.fd)
                return None
            self.device = candidate
            return candidate.info["id"]

    def command(self, args):
        with self.lock:
            if not self.device:
                raise ValueError("selected USB interface is disconnected")
            return self.device.command(args)
