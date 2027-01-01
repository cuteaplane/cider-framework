# SPDX-License-Identifier: GPL-3.0-or-later
"""NetworkManager and BlueZ adapters for the Intel desktop session."""
import ipaddress
import select
import socket
import struct
import sys
import time

NM = "org.freedesktop.NetworkManager"
ROOT = "/org/freedesktop/NetworkManager"
WIRELESS = NM + ".Device.Wireless"
AP = NM + ".AccessPoint"
BLUEZ = "org.bluez"
ADAPTER = BLUEZ + ".Adapter1"
DEVICE = BLUEZ + ".Device1"

# kernel/wifi.h. Keep IPv4 fields as network-order byte strings.
REPORT = struct.Struct("<4sIIiII4s4s4sI32s6sB9x")
SCAN = struct.Struct("<iIHBB32s6s514x")
COMMAND = struct.Struct("<4sIII")


def interface(bus, name, path, iface):
    import dbus
    return dbus.Interface(bus.get_object(name, path, introspect=False), iface)


def objects(bus, name, root):
    manager = interface(bus, name, root, "org.freedesktop.DBus.ObjectManager")
    return manager.GetManagedObjects(timeout=3, byte_arrays=True)


def access_point(ap):
    ssid = bytes(ap["Ssid"])[:32]
    bssid = bytes.fromhex(ap["HwAddress"].replace(":", ""))
    if len(bssid) != 6:
        raise ValueError("invalid BSSID")
    # NM exposes signal quality in percent. Approximate dBm over -100..-50.
    rssi = min(100, int(ap["Strength"])) // 2 - 100
    flags = int(ap["RsnFlags"]) | int(ap["WpaFlags"])
    if flags & (0x200 | 0x2000):
        security = 5  # enterprise
    elif flags & 0x400:
        security = 4  # SAE
    elif flags & 0x100:
        security = 3  # PSK
    elif flags:
        security = 0
    else:
        security = 2 if ap["Flags"] & 1 else 1
    return rssi, int(ap["Frequency"]), security, ssid, bssid


def wifi_snapshot(state):
    devices = [(path, obj) for path, obj in state.items() if WIRELESS in obj]
    if not devices:
        raise RuntimeError("no NetworkManager Wi-Fi adapter")
    path, obj = max(devices, key=lambda item: item[1][WIRELESS]["ActiveAccessPoint"] != "/")
    manager = state[ROOT][NM]
    powered = bool(manager["WirelessEnabled"] and manager["WirelessHardwareEnabled"])
    wlan = obj[WIRELESS]
    active = state.get(wlan["ActiveAccessPoint"], {}).get(AP) if powered else None
    addr = mask = gateway = bytes(4)
    speed = 0
    rssi, freq, security, ssid, bssid = 0, 0, 0, b"", bytes(6)
    if active:
        rssi, freq, security, ssid, bssid = access_point(active)
        speed = int(wlan["Bitrate"]) // 1000
        config = state.get(obj[NM + ".Device"]["Ip4Config"], {}).get(NM + ".IP4Config", {})
        for entry in config.get("AddressData", []):
            addr = ipaddress.IPv4Address(entry["address"]).packed
            mask = ipaddress.IPv4Network((0, int(entry["prefix"]))).netmask.packed
            break
        if config.get("Gateway"):
            gateway = ipaddress.IPv4Address(config["Gateway"]).packed
    report = REPORT.pack(b"IDWF", powered, bool(active), rssi, freq, speed, addr, mask,
                         gateway, len(ssid), ssid, bssid, security)
    points = [access_point(state[p][AP]) for p in wlan["AccessPoints"]
              if powered and AP in state.get(p, {})]
    points.sort(reverse=True)
    return path, report, points[:64], wlan.get("LastScan", -1)


def scan_packet(seq, points):
    header = struct.pack("<4sII", b"IDWS", seq, len(points))
    return header + b"".join(SCAN.pack(rssi, freq, 0, sec, len(ssid), ssid, bssid)
                             for rssi, freq, sec, ssid, bssid in points)


def snapshot(bus, rescan=False):
    info = wifi_snapshot(objects(bus, NM, "/org/freedesktop"))
    if rescan:
        import dbus
        try:
            interface(bus, NM, info[0], WIRELESS).RequestScan({}, signature="a{sv}", timeout=2)
        except dbus.DBusException:
            # Permissions and scan throttling vary. Always complete IDWC with the cache.
            return info
        latest = info
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            time.sleep(.25)
            latest = wifi_snapshot(objects(bus, NM, "/org/freedesktop"))
            if latest[3] != info[3]:
                break
        return latest
    return info


def stream(link, read_snapshot):
    pending = bytearray()
    last = None
    next_update = 0
    while True:
        if time.monotonic() >= next_update:
            _, report, points, _ = read_snapshot(False)
            if report != last:
                link.sendall(report)
                if last is None or report[4:12] != last[4:12]:
                    link.sendall(scan_packet(0, points))
                last = report
            next_update = time.monotonic() + 2
        if not select.select([link], [], [], max(0, next_update - time.monotonic()))[0]:
            continue
        chunk = link.recv(COMMAND.size - len(pending))
        if not chunk:
            return
        pending.extend(chunk)
        if len(pending) == COMMAND.size:
            magic, seq, op, _ = COMMAND.unpack(pending)
            pending.clear()
            if magic != b"IDWC":
                raise ValueError("invalid Wi-Fi command")
            if op == 1:
                _, _, points, _ = read_snapshot(True)
                link.sendall(scan_packet(seq, points))


def wifi_worker(path):
    import dbus
    while True:
        try:
            with socket.socket(socket.AF_UNIX) as link:
                link.settimeout(4)
                link.connect(path)
                bus = dbus.SystemBus(private=True)

                def read(scan):
                    try:
                        return snapshot(bus, scan)
                    except (dbus.DBusException, RuntimeError, KeyError):
                        # Radio removal or NM restart must not leave a stale association.
                        return None, b"IDWF" + bytes(REPORT.size - 4), [], -1

                try:
                    stream(link, read)
                finally:
                    bus.close()
        except (FileNotFoundError, ConnectionRefusedError):
            pass  # runner is still starting
        except Exception as exc:
            print("Wi-Fi link:", exc, file=sys.stderr)
        time.sleep(.25)


def wifi_control(bus, args):
    import dbus
    if args in (["power", "on"], ["power", "off"]):
        interface(bus, NM, ROOT, "org.freedesktop.DBus.Properties").Set(
            NM, "WirelessEnabled", dbus.Boolean(args[1] == "on", variant_level=1), timeout=3)
        return {"ok": True}
    if args != ["networks"] and not (len(args) == 2 and args[0] == "join"):
        raise ValueError("wifi networks | join UUID | power on|off")
    state = objects(bus, NM, "/org/freedesktop")
    device = wifi_snapshot(state)[0]
    profiles = []
    deadline = time.monotonic() + 2
    for path in state[device][NM + ".Device"]["AvailableConnections"][:64]:
        if time.monotonic() >= deadline:
            raise TimeoutError("timed out reading saved Wi-Fi profiles")
        try:
            settings = interface(bus, NM, path, NM + ".Settings.Connection").GetSettings(timeout=1)
        except dbus.DBusException:
            continue  # private or removed since enumeration
        info = settings["connection"]
        if info["type"] == "802-11-wireless":
            ssid = bytes(settings.get("802-11-wireless", {}).get("ssid", b""))
            profiles.append((path, {"name": str(info["id"]), "uuid": str(info["uuid"]),
                                    "ssid": ssid.decode(errors="replace")}))
    if args == ["networks"]:
        return [info for _, info in profiles]
    for path, info in profiles:
        if info["uuid"] == args[1]:
            interface(bus, NM, ROOT, NM).ActivateConnection(
                dbus.ObjectPath(path), dbus.ObjectPath(device), dbus.ObjectPath("/"), timeout=3)
            return {"pending": True}
    raise ValueError("expected an available saved Wi-Fi profile")


def wifi_command(bus, args, control=False):
    if control and args not in ([], ["scan"]):
        return wifi_control(bus, args)
    if args not in ([], ["scan"]):
        raise ValueError("wifi [scan]")
    _, report, points, _ = snapshot(bus, bool(args))
    _, on, connected, rssi, freq, speed, ip, _, _, size, ssid, bssid, _ = REPORT.unpack(report)
    if args:
        return [dict(ssid=s.decode(errors="replace"), bssid=b.hex(":"), MHz=f, dBm=r)
                for r, f, _, s, b in points]
    return dict(powered=bool(on), connected=bool(connected), ssid=ssid[:size].decode(errors="replace"),
                bssid=bssid.hex(":") if connected else None, IPv4=socket.inet_ntoa(ip), MHz=freq, Mbps=speed, dBm=rssi)


def bluetooth(bus, args):
    state = objects(bus, BLUEZ, "/")
    adapters = [obj[ADAPTER] for obj in state.values() if ADAPTER in obj]
    if not adapters:
        raise RuntimeError("no BlueZ adapter")
    paired = {path: obj[DEVICE] for path, obj in state.items()
              if DEVICE in obj and obj[DEVICE].get("Paired")}
    if not args:
        return dict(powered=any(a["Powered"] for a in adapters),
                    paired=[dict(address=str(d["Address"]), name=str(d.get("Alias", "")),
                                 connected=bool(d["Connected"])) for d in paired.values()])
    if len(args) != 2 or args[0] not in ("connect", "disconnect"):
        raise ValueError("bluetooth [connect|disconnect ADDRESS]")
    matches = [path for path, d in paired.items() if d["Address"].upper() == args[1].upper()]
    if len(matches) != 1:
        raise ValueError("expected one paired device with this address")
    device = interface(bus, BLUEZ, matches[0], DEVICE)
    if args[0] == "connect":
        device.Connect(timeout=15)
    else:
        device.Disconnect(timeout=15)
    return {"ok": True}
