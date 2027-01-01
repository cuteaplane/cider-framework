#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Session-local host hardware service. No TCP listener or command execution."""
import argparse
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

import native_registry
import radios
from usbfs import SelectedUsb, interfaces


class Backlight:
    def __init__(self, root=Path("/sys/class/backlight")):
        preferred = os.getenv("CIDER_BACKLIGHT")
        devices = [d for d in sorted(root.iterdir()) if not preferred or d.name == preferred]
        if not devices:
            raise ValueError("no matching backlight")
        self.node = devices[0]
        self.maximum = int((self.node / "max_brightness").read_text())
        if self.maximum < 1:
            raise ValueError("invalid backlight range")
        self.lock = threading.Lock()
        self.mirror = None

    def watch(self, directory):
        # Keep IODisplayParameters in sync with host hotkeys and panel events.
        self.mirror = (directory / "brightness").open("wb", buffering=0)
        self.command([])

        def refresh():
            while True:
                time.sleep(.5)
                try:
                    self.command([])
                except (OSError, ValueError):
                    os.pwrite(self.mirror.fileno(), b"\xff", 0)

        threading.Thread(target=refresh, daemon=True).start()

    def command(self, args):
        with self.lock:
            path = self.node / "brightness"
            if args:
                if len(args) != 1 or not 1 <= (percent := int(args[0])) <= 100:
                    raise ValueError("brightness [1..100]")
                raw = max(1, (percent * self.maximum + 50) // 100)
                try:
                    path.write_text(f"{raw}\n")
                except PermissionError:
                    # Let brightnessctl use the active session's logind permissions.
                    subprocess.run(["brightnessctl", "-q", "-c", "backlight", "-d",
                                    self.node.name, "set", str(raw)], timeout=2, check=True)
            raw = int(path.read_text())
            percent = round(raw * 100 / self.maximum)
            if self.mirror:
                os.pwrite(self.mirror.fileno(), bytes([percent]), 0)
            return dict(device=self.node.name, percent=percent)


def panel_updates(sock, backlight):
    while True:
        data = sock.recv(5)
        if len(data) != 4:
            continue
        slider, = struct.unpack("<I", data)
        if 1 <= slider <= 65537:  # IDPW carries the 16.16 value plus one.
            try:
                backlight.command([max(1, round((slider - 1) * 100 / 65536))])
            except (OSError, subprocess.SubprocessError) as exc:
                print("panel brightness:", exc, file=sys.stderr)


class Command(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        try:
            line = self.rfile.readline(33000)
            if not line.endswith(b"\n"):
                raise ValueError("expected a single bounded line")
            name, *args = line.decode("ascii").split()
            apply = name == "apply"
            if apply:
                name, *args = args
                if not ((name == "brightness" and len(args) == 1) or
                        (name == "wifi" and args in (["power", "on"], ["power", "off"]))):
                    raise ValueError("unsupported setter")
            if name not in self.server.devices:
                raise ValueError("unknown or disabled device")
            result = self.server.devices[name](args)
            if apply:
                result = True
        except Exception as exc:
            result = {"error": str(exc)}
        try:
            self.wfile.write(json.dumps(result, ensure_ascii=True).encode() + b"\n")
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket")
    parser.add_argument("--wifi-socket")
    parser.add_argument("--bluetooth", action="store_true")
    parser.add_argument("--brightness", action="store_true")
    parser.add_argument("--usb")
    parser.add_argument("--usb-enumerate", action="store_true")
    parser.add_argument("--wifi-control", action="store_true")
    parser.add_argument("--list-usb", action="store_true")
    args = parser.parse_args()
    if args.list_usb:
        for item in interfaces():
            print(json.dumps(item))
        return
    if not args.socket:
        parser.error("--socket required")
    os.umask(0o077)
    directory = Path(args.socket).parent
    nodes = []
    devices = {}
    if args.wifi_socket or args.bluetooth:
        import dbus
        bus = dbus.SystemBus()
        if args.bluetooth:
            try:
                nodes = native_registry.bluetooth_nodes(radios.objects(bus, radios.BLUEZ, "/"))
            except dbus.DBusException as exc:
                if exc.get_dbus_name() not in ("org.freedesktop.DBus.Error.ServiceUnknown",
                                              "org.freedesktop.DBus.Error.NameHasNoOwner"):
                    raise
                # A USB adapter may start BlueZ only after the session is up.
            devices["bluetooth"] = lambda argv: radios.bluetooth(bus, argv)
        if args.wifi_socket:
            radios.snapshot(bus)
            devices["wifi"] = lambda argv: radios.wifi_command(bus, argv, args.wifi_control)
            threading.Thread(target=radios.wifi_worker, args=(args.wifi_socket,), daemon=True).start()
    if args.brightness:
        light = Backlight()
        light.watch(directory)
        devices["brightness"] = light.command
        updates = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        updates.bind(args.socket + ".panel")
        threading.Thread(target=panel_updates, args=(updates, light), daemon=True).start()
    selected = SelectedUsb(args.usb) if args.usb else None
    if selected:
        devices["usb"] = selected.command

    def inventory():
        selector = selected.refresh() if selected else None
        if args.usb_enumerate:
            return native_registry.usb_nodes()
        return native_registry.usb_nodes(selector, missing_ok=True) if selector else []

    usb = inventory if args.usb_enumerate or selected else None
    if usb:
        nodes.extend(usb())
    if not devices and not args.usb_enumerate:
        parser.error("no hardware selected")
    live = bool(args.bluetooth or usb)
    registry = native_registry.Registry(directory, args.brightness, live)
    registry.update(nodes)
    if live:
        threading.Thread(target=native_registry.watch, args=(registry, args.bluetooth, usb), daemon=True).start()
    with socketserver.UnixStreamServer(args.socket, Command) as server:
        server.devices = devices
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"cider hardware: {error}")
