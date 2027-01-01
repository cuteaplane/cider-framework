# SPDX-License-Identifier: GPL-3.0-or-later
"""Translate the selected Linux devices into a boot-time IOKit subtree."""
from pathlib import Path
import struct

import radios
import usbfs


def serialize(obj):
    """OSSerializeBinary subset understood by ikernel's existing BinParser."""
    out = bytearray(b"\xd3\0\0\0")

    def encode(item, last, symbol=False):
        def tag(kind, size):
            out.extend(struct.pack("<I", (0x80000000 if last else 0) | kind << 24 | size))

        if isinstance(item, dict):
            tag(1, len(item))
            for i, (key, value) in enumerate(item.items()):
                encode(key, False, True)
                encode(value, i == len(item) - 1)
        elif isinstance(item, list):
            tag(2, len(item))
            for i, value in enumerate(item):
                encode(value, i == len(item) - 1)
        elif isinstance(item, bool):
            tag(11, int(item))
        elif isinstance(item, int):
            tag(4, 32 if item <= 0xffffffff else 64)
            out.extend(struct.pack("<Q", item))
        else:
            raw = item if isinstance(item, bytes) else item.encode() + (b"\0" if symbol else b"")
            tag(10 if isinstance(item, bytes) else 8 if symbol else 9, len(raw))
            out.extend(raw)
            out.extend(bytes(-len(raw) % 4))

    encode(obj, True)
    return bytes(out)


def node(name, cls, props, *, parents=(), usb=False):
    # Registry names also form paths. Preserve the full product name in the properties.
    safe = "".join(c if c.isprintable() and c not in ":/@" else "_" for c in name)
    return {"name": safe.encode()[:95].decode(errors="ignore") or cls, "class": cls,
            "chain": [cls, *parents, "IOService", "IORegistryEntry", "OSObject"],
            "planes": 5 if usb else 1, "props": {"IOClass": cls, **props}, "children": []}


def text(directory, key, fallback=""):
    try:
        return (directory / key).read_text(errors="replace").strip()[:255]
    except FileNotFoundError:
        return fallback


def location(bus, ports):
    # The top byte identifies the root bus, followed by six four-bit port numbers.
    loc = bus << 24
    for i, port in enumerate(ports[:6]):
        loc |= min(port, 15) << (20 - 4 * i)
    return loc


def usb_nodes(selected=None, root=usbfs.SYS):
    """Enumerate information only. No driver detach, device open or serial number read."""
    trees = {}
    devices = {}
    for path in sorted(root.glob("*-*"), key=lambda p: (p.name.count("."), p.name)):
        if ":" in path.name:
            continue
        try:
            bus = usbfs.number(path / "busnum")
            dev = usbfs.number(path / "devnum")
            if selected and not selected.startswith(f"{bus:03}:{dev:03}:"):
                continue
            ports = [int(v) for v in path.name.partition("-")[2].split(".")]
            vid = usbfs.number(path / "idVendor", 16)
            pid = usbfs.number(path / "idProduct", 16)
            speed = float(text(path, "speed", "0"))
            product = text(path, "product") or f"USB {vid:04x}-{pid:04x}"
            loc = location(bus, ports)
            props = {
                "idVendor": vid, "idProduct": pid, "USB Product Name": product,
                "USB Vendor Name": text(path, "manufacturer"),
                "bcdDevice": usbfs.number(path / "bcdDevice", 16),
                "bDeviceClass": usbfs.number(path / "bDeviceClass", 16),
                "bDeviceSubClass": usbfs.number(path / "bDeviceSubClass", 16),
                "bDeviceProtocol": usbfs.number(path / "bDeviceProtocol", 16),
                "bNumConfigurations": usbfs.number(path / "bNumConfigurations"),
                "USB Address": dev, "sessionID": (loc << 32) | dev, "locationID": loc,
                "Device Speed": sum(speed >= v for v in (12, 480, 5000, 10000)),
                "PortNum": ports[-1], "IOProviderClass": "AppleUSBHostPort",
            }
            device = node(product, "IOUSBHostDevice", props, parents=["IOUSBDevice"], usb=True)
            for interface in sorted(root.glob(path.name + ":*")):
                index = usbfs.number(interface / "bInterfaceNumber", 16)
                if selected and selected != f"{bus:03}:{dev:03}:{index}":
                    continue
                props = {"idVendor": vid, "idProduct": pid, "locationID": loc,
                         "bInterfaceNumber": index, "IOProviderClass": "IOUSBHostDevice"}
                for key in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol", "bNumEndpoints"):
                    props[key] = usbfs.number(interface / key, 16)
                device["children"].append(node(f"Interface {index}", "IOUSBHostInterface",
                                               props, parents=["IOUSBInterface"]))
        except (OSError, ValueError):
            continue  # unplug or incomplete sysfs entry
        if selected and not device["children"]:
            raise ValueError("selected USB interface disappeared")
        if bus not in trees:
            trees[bus] = node(f"USB Bus {bus}", "AppleUSBHostController",
                              {"locationID": location(bus, []), "USBBusNumber": bus,
                               "IOProviderClass": "IORegistryEntry"},
                              parents=["IOUSBHostController", "IOUSBController"], usb=True)
        parent = devices.get(path.name.rpartition(".")[0], trees[bus])
        port = node(f"Port {ports[-1]}", "AppleUSBHostPort", {"port": ports[-1], "locationID": loc,
                    "IOProviderClass": parent["class"]}, parents=["IOUSBHostPort"], usb=True)
        port["children"].append(device)
        parent["children"].append(port)
        devices[path.name] = device
    if selected and not trees:
        raise ValueError("selected USB device disappeared")
    return list(trees.values())


def bluetooth_nodes(state):
    controllers = []
    for path, objects in sorted(state.items()):
        if radios.ADAPTER not in objects:
            continue
        adapter = objects[radios.ADAPTER]
        address = adapter["Address"]
        controller = node("IOBluetoothHCIController", "IOBluetoothHCIController", {
            "IOProviderClass": "IORegistryEntry", "ControllerAddress": address,
            "BluetoothAddress": bytes.fromhex(address.replace(":", "")),
            "ControllerName": adapter.get("Alias", "Bluetooth"),
            "ControllerPowerState": int(adapter["Powered"]), "Transport": "BlueZ",
        })
        for _, entry in sorted(state.items()):
            dev = entry.get(radios.DEVICE, {})
            if dev.get("Adapter") != path or not dev.get("Paired"):
                continue
            name = dev.get("Alias") or dev["Address"]
            device = node(name, "IOBluetoothDevice", {
                "IOProviderClass": "IOBluetoothHCIController", "Name": name, "Address": dev["Address"],
                "BluetoothAddress": bytes.fromhex(dev["Address"].replace(":", "")),
                "ClassOfDevice": int(dev.get("Class", 0)), "Paired": True,
                "Connected": bool(dev.get("Connected")), "VendorIDSource": 0,
            })
            controller["children"].append(device)
        controllers.append(controller)
    return controllers


def publish(directory, nodes, brightness):
    # Never modify the prepared seed or the persistent Data overlay.
    snapshot = serialize({"devices": nodes, "backlight": brightness})
    if len(snapshot) > 2**20:
        raise ValueError("hardware registry exceeds 1 MiB")
    (Path(directory) / "registry.bin").write_bytes(snapshot)
