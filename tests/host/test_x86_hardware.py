# SPDX-License-Identifier: GPL-3.0-or-later
"""No live radio, USB claim, panel, or sound device required."""
import ctypes
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

HW = Path(__file__).resolve().parents[2] / "ports/host/linux/hardware"
sys.path.insert(0, str(HW))
import native_registry
import radios
import service
import usbfs


def network():
    nm = radios.NM
    return {
        radios.ROOT: {nm: {"WirelessEnabled": True, "WirelessHardwareEnabled": True}},
        "/dev": {radios.WIRELESS: {"ActiveAccessPoint": "/ap", "AccessPoints": ["/ap"],
                                   "Bitrate": 574000}, nm + ".Device": {"Ip4Config": "/config"}},
        "/ap": {radios.AP: {"Ssid": b"test", "HwAddress": "02:11:22:33:44:55",
                            "Strength": 70, "Frequency": 5220, "RsnFlags": 0x400, "WpaFlags": 0}},
        "/config": {nm + ".IP4Config": {"AddressData": [{"address": "192.0.2.4", "prefix": 24}],
                                         "Gateway": "192.0.2.1"}},
    }


class Hardware(unittest.TestCase):
    def test_wire_layout_and_power_off(self):
        state = network()
        _, report, points, _ = radios.wifi_snapshot(state)
        self.assertEqual(len(report), 88)
        self.assertEqual(struct.unpack_from("<4sIIiII", report), (b"IDWF", 1, 1, -65, 5220, 574))
        self.assertEqual(report[24:36], bytes.fromhex("c0000204 ffffff00 c0000201"))
        self.assertEqual(report[40:44], b"test")
        self.assertEqual(report[72:79], bytes.fromhex("02112233445504"))
        self.assertEqual(len(radios.scan_packet(7, points * 64)), 12 + 64 * 564)
        state[radios.ROOT][radios.NM]["WirelessEnabled"] = False
        _, report, points, _ = radios.wifi_snapshot(state)
        self.assertEqual(report[4:], bytes(84))
        self.assertEqual(points, [])

    def test_guest_scan_split_and_coalesced(self):
        a, b = socket.socketpair()
        with a, b, b.makefile("rb") as reader:
            b.settimeout(2)
            reads = []

            def sample(scan):
                reads.append(scan)
                return radios.wifi_snapshot(network())

            t = threading.Thread(target=radios.stream, args=(a, sample), daemon=True)
            t.start()
            self.assertEqual(len(reader.read(88 + 576)), 88 + 576)
            cmd = radios.COMMAND.pack(b"IDWC", 41, 1, 0)
            b.sendall(cmd[:3])
            b.sendall(cmd[3:] + radios.COMMAND.pack(b"IDWC", 42, 1, 0))
            for seq in (41, 42):
                batch = reader.read(576)
                self.assertEqual(struct.unpack_from("<4sII", batch), (b"IDWS", seq, 1))
                self.assertEqual(batch[24:28], b"test")
            b.shutdown(socket.SHUT_WR)
            t.join(2)
            self.assertFalse(t.is_alive())
            self.assertEqual(reads, [False, True, True])

    def test_only_paired_bluetooth(self):
        state = {"/a": {radios.ADAPTER: {"Powered": True}},
                 "/dev": {radios.DEVICE: {"Paired": True, "Address": "AA", "Connected": False}},
                 "/other": {radios.DEVICE: {"Paired": False, "Address": "BB"}}}
        with patch.object(radios, "objects", return_value=state), patch.object(radios, "interface") as proxy:
            self.assertEqual(len(radios.bluetooth(None, [])["paired"]), 1)
            with self.assertRaises(ValueError):
                radios.bluetooth(None, ["connect", "BB"])
            proxy.assert_not_called()
            radios.bluetooth(None, ["connect", "aa"])
            proxy.return_value.Connect.assert_called_once()
            radios.bluetooth(None, ["disconnect", "AA"])
            proxy.return_value.Disconnect.assert_called_once()

    def test_apple_settings_extensions(self):
        repo = HW.parents[3]
        source = (repo / "guest/hardware/CiderHardware.m").read_text()
        script = (repo / "scripts/build-hardware-settings.sh").read_text()
        proc = (repo / "kernel/proc.cpp").read_text()
        for name, api in (("Wi-Fi", "CoreWiFi"), ("DisplaysExt", "DisplayServices")):
            self.assertIn(f"Extensions/{name}.appex/Contents/MacOS/{name}", proc)
            self.assertIn(f"/CiderHardware/Cider{api}.dylib", proc)
            self.assertIn(api, script)
            self.assertIn("CIDER_" + api, source)
        self.assertNotIn("NSPreferencePane", source)
        self.assertIn("/CiderHardware/control.sock", source)

    def test_live_registry_generation_and_atomic_replace(self):
        def device(address, connected=False):
            return native_registry.node("fixture", "IOBluetoothDevice",
                                        {"Address": address, "Connected": connected})

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "registry.bin"
            a, b = device("01"), device("02")
            registry = native_registry.publish(tmp, [a, b], False)
            with path.open("rb") as original:
                self.assertFalse(registry.update([device("01"), device("02")]))
                self.assertTrue(registry.update([device("02")]))
                self.assertNotEqual(original.read(), path.read_bytes())
            new, existing = device("01"), device("02")
            self.assertTrue(registry.update([existing, new]))
            self.assertEqual(existing["generation"], b["generation"])
            self.assertEqual(existing["slot"], b["slot"])
            self.assertNotEqual(new["generation"], a["generation"])
            linked = device("01", True)
            self.assertTrue(registry.update([linked]))
            self.assertNotEqual(linked["generation"], new["generation"])
            latest = path.read_bytes()
            with self.assertRaises(ValueError):
                registry.update([device("01"), device("01")])
            self.assertEqual(latest, path.read_bytes())

    def test_usb_reclaim_only_original(self):
        for serial in ("fixture", ""):
            with self.subTest(serial=serial), tempfile.TemporaryDirectory() as tmp:
                port = Path(tmp) / "1-4"
                port.mkdir()
                for key, value in dict(busnum="1", devnum="2", idVendor="abcd",
                                       idProduct="0001", serial=serial).items():
                    (port / key).write_text(value)

                def claim(selector):
                    return Mock(fd=55, info=dict(id=selector, vendor=0xabcd, product=1,
                                                endpoints={1: "Bulk"}))

                with patch.object(usbfs, "UsbInterface", side_effect=claim) as create, \
                        patch.object(usbfs.os, "close") as close, patch.object(usbfs.select, "poll") as poll:
                    poll.return_value.poll.return_value = []
                    usb = usbfs.SelectedUsb("001:002:0", Path(tmp))
                    self.assertEqual(usb.refresh(), "001:002:0")
                    (port / "devnum").unlink()
                    self.assertIsNone(usb.refresh())
                    close.assert_called_once_with(55)
                    with self.assertRaises(ValueError):
                        usb.command(["transfer", "1", "00"])
                    (port / "devnum").write_text("3")
                    (port / "serial").write_text("other")
                    self.assertIsNone(usb.refresh())
                    create.assert_called_once()
                    (port / "serial").write_text(serial)
                    self.assertEqual(usb.refresh(), "001:003:0" if serial else None)
                    self.assertEqual(create.call_count, 2 if serial else 1)

    def test_usb_registry_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for dev, name in enumerate(["1-3", "1-3.2"], 1):
                d = root / name
                d.mkdir()
                for key, value in dict(busnum="1", devnum=str(dev), product="A/B", serial="private",
                                       idVendor="a012", idProduct="00ff", bcdDevice="0100", speed="480",
                                       bDeviceClass="00", bDeviceSubClass="00", bDeviceProtocol="00",
                                       bNumConfigurations="1").items():
                    (d / key).write_text(value)
                for index in range(2):
                    interface = root / f"{name}:1.{index}"
                    interface.mkdir()
                    (interface / "bInterfaceNumber").write_text(f"{index:02x}")
                    for field in ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol", "bNumEndpoints"]:
                        (interface / field).write_text("01")
            bus, = native_registry.usb_nodes(root=root)
            parent = bus["children"][0]["children"][0]
            child = parent["children"][2]["children"][0]
            self.assertEqual(child["name"], "A_B")
            self.assertEqual(child["props"]["locationID"], 0x01320000)
            self.assertEqual(child["props"]["Device Speed"], 2)
            self.assertEqual(child["planes"], 5)
            self.assertEqual(child["children"][0]["planes"], 1)
            self.assertIn("IOUSBDevice", child["chain"])
            bus, = native_registry.usb_nodes("001:002:1", root)
            interface, = bus["children"][0]["children"][0]["children"]
            self.assertEqual(interface["props"]["bInterfaceNumber"], 1)
            native_registry.publish(root, [bus], False)
            raw = (root / "registry.bin").read_bytes()
            self.assertEqual(raw[:4], b"\xd3\0\0\0")
            self.assertNotIn(b"private", raw)
            with self.assertRaises(ValueError):
                native_registry.usb_nodes("001:007:0", root)

    def test_bluetooth_registry_scope(self):
        state = {"/a": {radios.ADAPTER: {"Powered": True, "Address": "01:02:03:04:05:06"}},
                 "/a/p": {radios.DEVICE: {"Paired": True, "Adapter": "/a", "Alias": "耳机",
                                          "Address": "01:02:03:04:05:07", "Connected": False}},
                 "/a/x": {radios.DEVICE: {"Paired": False, "Adapter": "/a"}},
                 "/b/p": {radios.DEVICE: {"Paired": True, "Adapter": "/b"}}}
        controller, = native_registry.bluetooth_nodes(state)
        self.assertEqual(controller["class"], "IOBluetoothHCIController")
        device, = controller["children"]
        self.assertEqual(device["class"], "IOBluetoothDevice")
        self.assertEqual(device["props"]["Name"], "耳机")
        self.assertEqual(device["props"]["BluetoothAddress"], bytes([1, 2, 3, 4, 5, 7]))
        self.assertFalse(device["props"]["Connected"])

    def test_wifi_write_requires_control_and_available_profile(self):
        state = network()
        state["/dev"][radios.NM + ".Device"]["AvailableConnections"] = ["/wlan", "/wired"]
        bus = Mock()
        dbus = Mock(Boolean=lambda v, **kw: v, ObjectPath=str)
        profiles = {"/wlan": "802-11-wireless", "/wired": "802-3-ethernet"}

        def proxy(_, name, path, iface):
            if path == radios.ROOT:
                return bus
            settings = {"connection": {"id": "saved", "type": profiles[path], "uuid": path[1:]}}
            connection = Mock()
            connection.GetSettings.return_value = settings
            return connection

        with patch.dict(sys.modules, dbus=dbus), patch.object(radios, "objects", return_value=state), \
                patch.object(radios, "interface", side_effect=proxy):
            for args in [["power", "off"], ["networks"], ["join", "wlan"]]:
                with self.assertRaises(ValueError):
                    radios.wifi_command(None, args)
            bus.Set.assert_not_called()
            self.assertEqual(radios.wifi_command(None, ["networks"], True), [{"name": "saved", "uuid": "wlan", "ssid": ""}])
            for uuid in ["wired", "unknown", "/wlan"]:
                with self.assertRaises(ValueError):
                    radios.wifi_command(None, ["join", uuid], True)
            bus.ActivateConnection.assert_not_called()
            radios.wifi_command(None, ["join", "wlan"], True)
            bus.ActivateConnection.assert_called_once_with("/wlan", "/dev", "/", timeout=3)
            radios.wifi_command(None, ["power", "off"], True)
            bus.Set.assert_called_once_with(radios.NM, "WirelessEnabled", False, timeout=3)

    def test_brightness_bounds(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CIDER_BACKLIGHT="screen"):
            d = Path(tmp) / "screen"
            d.mkdir()
            (d / "brightness").write_text("20")
            (d / "max_brightness").write_text("500")
            light = service.Backlight(Path(tmp))
            self.assertEqual(light.command([])["percent"], 4)
            light.command(["61"])
            for value in ["-1", "0", "101", "bad"]:
                with self.assertRaises(ValueError):
                    light.command([value])
            self.assertEqual((d / "brightness").read_text(), "305\n")

    def test_usbfs_abi_and_limits(self):
        info = dict(interface=3, endpoints={0x81: "Interrupt", 2: "Bulk", 4: "Isoc"})

        def emulate(fd, request, buf):
            self.assertEqual(fd, 12)
            self.assertEqual(len(buf), 24)
            if request == usbfs.CONTROL:
                kind, code, value, index, size, timeout, ptr = usbfs.CTRL_ARGS.unpack(buf)
                self.assertEqual((kind, code, value, index, size, timeout), (0x41, 1, 5, 3, 2, 1000))
            else:
                self.assertEqual(request, usbfs.BULK)
                ep, size, timeout, ptr = usbfs.BULK_ARGS.unpack(buf)
                if ep == 0x81:
                    self.assertEqual(size, 64)
                    ctypes.memmove(ptr, b"xyz", 3)
                    return 3
                self.assertEqual(ep, 2)
            self.assertEqual(ctypes.string_at(ptr, size), b"\x00\xff")
            return size

        with patch.object(usbfs.fcntl, "ioctl", side_effect=emulate) as ioctl:
            for line in ("transfer 0x81 16385", "transfer 3 aa", "transfer 4 ff",
                         "control 0x40 1 5 ff", "transfer 2 gg", "transfer 0x81 -1"):
                with self.assertRaises(ValueError):
                    usbfs.transfer(12, info, line.split())
            ioctl.assert_not_called()
            for line in ("transfer 2 00ff", "control 0x41 1 5 00ff"):
                self.assertEqual(usbfs.transfer(12, info, line.split())["count"], 2)
            self.assertEqual(usbfs.transfer(12, info, ["transfer", "0x81", "64"]),
                             {"count": 3, "hex": "78797a"})

    def test_usb_busy_and_bad_paths(self):
        with patch.object(usbfs, "interfaces", return_value=[dict(id="001:002:0", driver="usb-storage")]), \
                patch.object(usbfs.os, "open") as opened:
            for bad in ("001:002:0", "001:002:1", "/dev/bus/usb", "../foo"):
                with self.assertRaises(ValueError):
                    usbfs.UsbInterface(bad)
            opened.assert_not_called()

    def test_command_socket_capabilities(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = tmp + "/control.sock"
            with service.socketserver.UnixStreamServer(path, service.Command) as server:
                server.devices = {"brightness": lambda args: {"percent": 45}}
                for command in (b"brightness", b"usb", b"bluetooth", b"wifi", b""):
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(1)
                        client.connect(path)
                        client.sendall(command + b"\n")
                        server.handle_request()
                        answer = json.loads(client.recv(1024))
                        self.assertEqual("error" in answer, command != b"brightness")


@unittest.skipUnless(os.getenv("CIDER_TEST_AUDIO"), "requires built audio player")
class Sound(unittest.TestCase):
    def test_idle_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            with subprocess.Popen([os.environ["CIDER_TEST_AUDIO"], "--socket", tmp + "/missing",
                                   "--backend", "null", "--wait-ms", "forever"]) as proc:
                try:
                    time.sleep(.25)
                    self.assertIsNone(proc.poll())
                    proc.terminate()
                    self.assertEqual(proc.wait(2), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
