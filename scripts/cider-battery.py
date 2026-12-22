#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bridge Linux power_supply sysfs readings to ikernel's IDBT battery link.

The Linux desktop is the phone whose BatteryManager the guest reads.  This
process is a client of ikernel's --battery-socket (kernel/hostlink.h) and
sends the 40-byte little-endian record whenever the reading changes:

    u32 'IDBT', i32 percent, status, plugged, present, temperature (0.1 C),
    voltage (mV), current (mA into the battery), charge (mAh), cycles.

Inputs come only from the power_supply class attributes needed for those
fields.  Identity attributes (manufacturer, model_name, serial_number,
technology) and uevent are never opened, and sysfs is opened read-only.

Linux's ABI units are converted to the link's: voltages in uV to mV,
currents in uA to mA (power_now in uW and voltage_now in uV to mA when
current_now is absent), charge in uAh to mAh (or energy_now in uWh over
voltage_now in uV), and temperature already in 1/10 degree Celsius.
current_now/power_now direction is positive into the battery and negative
while discharging; for Charging/Discharging the (possibly vendor-signed)
magnitude is signed from status, matching Android's BatteryLink.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import time

IDBT_MAGIC = 0x54424449  # 'IDBT'
IDBT_STRUCT = struct.Struct("<I9i")  # 40 bytes
SYSFS_ROOT = Path("/sys/class/power_supply")

# Android BatteryManager constants carried by the link (kernel/battery.h).
STATUS_UNKNOWN = 1
STATUS_CHARGING = 2
STATUS_DISCHARGING = 3
STATUS_NOT_CHARGING = 4
STATUS_FULL = 5

PLUGGED_AC = 1
PLUGGED_USB = 2
PLUGGED_WIRELESS = 4

STATUS_NAMES = {
    "unknown": STATUS_UNKNOWN,
    "charging": STATUS_CHARGING,
    "discharging": STATUS_DISCHARGING,
    "not charging": STATUS_NOT_CHARGING,
    "full": STATUS_FULL,
}

# One re-read per second is live enough for a fuel gauge and avoids a busy
# loop; select() also wakes immediately when the kernel closes the socket.
POLL_INTERVAL = 1.0
# ikernel may create its socket shortly after this service starts, or restart.
RETRY_INTERVAL = 0.5
SEND_TIMEOUT = 2.0


@dataclass(frozen=True)
class Report:
    percent: int
    status: int
    plugged: int
    present: int
    temperature: int  # 0.1 degrees Celsius
    voltage: int  # mV
    current: int  # mA into the battery, negative while discharging
    charge: int  # mAh left, -1 when not known
    cycles: int  # -1 when not known

    def pack(self) -> bytes:
        return IDBT_STRUCT.pack(
            IDBT_MAGIC,
            self.percent,
            self.status,
            self.plugged,
            self.present,
            self.temperature,
            self.voltage,
            self.current,
            self.charge,
            self.cycles,
        )


def _trunc_div(numerator: int, denominator: int) -> int:
    """Integer division towards zero (Python's // rounds negatives down)."""
    quotient = abs(numerator) // abs(denominator)
    return -quotient if (numerator < 0) != (denominator < 0) else quotient


def _clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def read_attr(path: Path) -> str | None:
    """Read one sysfs attribute, or None when it is absent or unreadable."""
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _parse_int(text: str | None) -> int | None:
    if text is None:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


def _supply_dirs(root: Path) -> list[Path]:
    try:
        entries = sorted(root.iterdir(), key=lambda path: path.name)
    except OSError:
        return []
    return [entry for entry in entries if entry.is_dir()]


def _plugged_bit(kind: str) -> int:
    if kind == "mains":
        return PLUGGED_AC
    if kind == "wireless":
        return PLUGGED_WIRELESS
    if kind.startswith("usb"):
        return PLUGGED_USB
    return 0


def read_report(root: Path = SYSFS_ROOT) -> Report:
    """Build one IDBT report from the current power_supply sysfs state."""
    plugged = 0
    battery: Path | None = None
    battery_present = False
    absent_battery: Path | None = None

    for entry in _supply_dirs(root):
        kind = (read_attr(entry / "type") or "").strip().lower()
        if kind == "battery":
            # power_supply ABI: a missing present attribute means present.
            present = _parse_int(read_attr(entry / "present")) != 0
            if present:
                if battery is None:
                    battery = entry
                    battery_present = True
            elif absent_battery is None:
                absent_battery = entry
        else:
            bit = _plugged_bit(kind)
            if bit and _parse_int(read_attr(entry / "online")) == 1:
                plugged |= bit

    if battery is None:
        battery = absent_battery
        battery_present = False
    plugged = _clamp(plugged, 0, 0x7FFFFFFF)

    if battery is None or not battery_present:
        # No battery, or the battery slot is empty: report absent rather than
        # inventing a charge level.  External power is still reported.
        return Report(0, STATUS_UNKNOWN, plugged, 0, 0, 0, 0, -1, -1)

    cache: dict[str, int | None] = {}

    def attr(name: str) -> int | None:
        if name not in cache:
            cache[name] = _parse_int(read_attr(battery / name))
        return cache[name]

    status_text = read_attr(battery / "status")
    status = STATUS_NAMES.get((status_text or "").lower(), STATUS_UNKNOWN)

    capacity = attr("capacity")
    if capacity is not None and capacity >= 0:
        percent = _clamp(capacity, 0, 100)
    else:
        charge_now = attr("charge_now")
        charge_full = attr("charge_full")
        energy_now = attr("energy_now")
        energy_full = attr("energy_full")
        if charge_now is not None and charge_now >= 0 and charge_full is not None and charge_full > 0:
            percent = _clamp(charge_now * 100 // charge_full, 0, 100)
        elif energy_now is not None and energy_now >= 0 and energy_full is not None and energy_full > 0:
            percent = _clamp(energy_now * 100 // energy_full, 0, 100)
        else:
            # The link has no "unknown" percentage; 0 is the only honest
            # placeholder available when the kernel exposes none.
            percent = 0

    voltage_uv = attr("voltage_now")
    if voltage_uv is None:
        voltage = 0
    else:
        voltage = _clamp(_trunc_div(voltage_uv, 1000), 0, 100000)

    current_ua = attr("current_now")
    if current_ua is not None:
        current = _trunc_div(current_ua, 1000)
    else:
        power_uw = attr("power_now")
        if power_uw is not None and voltage_uv is not None and voltage_uv > 0:
            # uW / uV = mA directly: (P*1e-6 W) / (V*1e-6 V) = P/V A.
            current = _trunc_div(power_uw * 1000, voltage_uv)
        else:
            current = 0
    # Vendors disagree on the sign of current_now/power_now; the charging
    # status is authoritative for these two states.  Other states preserve
    # the ABI sign (positive into the battery, e.g. a full-cell trickle).
    if status == STATUS_CHARGING:
        current = abs(current)
    elif status == STATUS_DISCHARGING:
        current = -abs(current)
    current = _clamp(current, -100000, 100000)

    charge_now = attr("charge_now")
    if charge_now is not None and charge_now >= 0:
        charge = _trunc_div(charge_now, 1000)  # uAh -> mAh
    else:
        energy_now = attr("energy_now")
        if energy_now is not None and energy_now >= 0 and voltage_uv is not None and voltage_uv > 0:
            # uWh / uV = Ah; times 1000 is mAh.
            charge = _trunc_div(energy_now * 1000, voltage_uv)
        else:
            charge = -1
    if charge < 0:
        charge = -1
    else:
        charge = _clamp(charge, 0, 0x7FFFFFFF)

    cycles_value = attr("cycle_count")
    # ABI: cycle_count 0 means cycle information is not available.
    if cycles_value is not None and cycles_value > 0:
        cycles = _clamp(cycles_value, 1, 0x7FFFFFFF)
    else:
        cycles = -1

    temperature_value = attr("temp")  # already in 1/10 degrees Celsius
    if temperature_value is None:
        temperature = 0
    else:
        temperature = _clamp(temperature_value, -2731, 2000)

    return Report(
        percent=percent,
        status=status,
        plugged=plugged,
        present=1,
        temperature=temperature,
        voltage=voltage,
        current=current,
        charge=charge,
        cycles=cycles,
    )


class _Stop(Exception):
    """Raised by the signal handler to leave the loop cleanly."""


class BatteryBridge:
    def __init__(
        self,
        socket_path: str | Path,
        *,
        sysfs_root: Path = SYSFS_ROOT,
        poll_interval: float = POLL_INTERVAL,
        retry_interval: float = RETRY_INTERVAL,
        send_timeout: float = SEND_TIMEOUT,
    ):
        self.socket_path = str(socket_path)
        self.sysfs_root = Path(sysfs_root)
        self.poll_interval = poll_interval
        self.retry_interval = retry_interval
        self.send_timeout = send_timeout

    def read(self) -> Report:
        return read_report(self.sysfs_root)

    def _connect(self) -> socket.socket | None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.send_timeout)
        try:
            sock.connect(self.socket_path)
        except OSError:
            sock.close()
            return None
        except BaseException:
            sock.close()
            raise
        return sock

    def _send(self, sock: socket.socket, report: Report) -> bool:
        try:
            sock.sendall(report.pack())
            return True
        except OSError:
            return False

    @staticmethod
    def _stopped(stop_event) -> bool:
        return stop_event is not None and stop_event.is_set()

    def _sleep(self, seconds: float, stop_event) -> None:
        if stop_event is not None:
            stop_event.wait(seconds)
        else:
            time.sleep(seconds)

    def _serve(self, sock: socket.socket, stop_event) -> None:
        report = self.read()
        if not self._send(sock, report):
            return
        last = report
        while not self._stopped(stop_event):
            try:
                ready, _, _ = select.select([sock], [], [], self.poll_interval)
            except (OSError, ValueError):
                return
            if ready:
                try:
                    data = sock.recv(1)
                except OSError:
                    return
                if not data:
                    return  # ikernel closed its end (restart or shutdown)
            report = self.read()
            if report != last:
                if not self._send(sock, report):
                    return
                last = report

    def run(self, stop_event=None) -> int:
        while not self._stopped(stop_event):
            sock = self._connect()
            if sock is None:
                self._sleep(self.retry_interval, stop_event)
                continue
            try:
                self._serve(sock, stop_event)
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
            if not self._stopped(stop_event):
                self._sleep(self.retry_interval, stop_event)
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send Linux power_supply readings to ikernel's IDBT battery socket."
    )
    parser.add_argument("--socket", required=True, metavar="PATH", help="battery Unix socket")
    args = parser.parse_args(argv)

    previous = {}

    def stop(signum, frame):
        raise _Stop()

    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                previous[sig] = signal.signal(sig, stop)
            except (ValueError, OSError):
                pass
        return BatteryBridge(args.socket).run()
    except (_Stop, KeyboardInterrupt):
        return 0
    finally:
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


if __name__ == "__main__":
    sys.exit(main())
