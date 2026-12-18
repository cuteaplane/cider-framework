#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validates the cider-session Mach-O without an Apple SDK.

    check_session.py PATH

Checks, all in pure Python:
  * thin 64-bit x86_64 MH_EXECUTE Mach-O;
  * a __CGPreLoginApp,__cgpreloginapp section carrying non-empty data;
  * an embedded code signature whose XML entitlements carry
    com.apple.private.SkyLight.loginwindow == true.
"""
import plistlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_ENTITLEMENTS_XML = 0xFADE7171


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    data = open(sys.argv[1], "rb").read()
    if len(data) < 32:
        fail("file too small")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(
        "<8I", data, 0)
    if magic != MH_MAGIC_64:
        fail("not a 64-bit little-endian Mach-O")
    if cputype != CPU_TYPE_X86_64:
        fail(f"cputype {cputype:#x} is not x86_64")
    if filetype != MH_EXECUTE:
        fail(f"filetype {filetype} is not MH_EXECUTE")
    print("PASS Mach-O: x86_64 MH_EXECUTE")

    prelogin = None
    sig_cmd = None
    at = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", data, at + 64)[0]
            sat = at + 72
            for _ in range(nsects):
                sectname = bytes(data[sat:sat + 16]).rstrip(b"\0").decode("ascii", "replace")
                segname = bytes(data[sat + 16:sat + 32]).rstrip(b"\0").decode("ascii", "replace")
                _addr, ssize, offset = struct.unpack_from("<QQI", data, sat + 32)
                if sectname == "__cgpreloginapp" and segname == "__CGPreLoginApp":
                    if ssize == 0 or offset == 0 or offset + ssize > len(data):
                        fail("__CGPreLoginApp,__cgpreloginapp section is empty or out of range")
                    prelogin = (ssize, data[offset:offset + ssize])
                sat += 80
        elif cmd == LC_CODE_SIGNATURE:
            sig_cmd = at
        at += size

    if prelogin is None:
        fail("missing __CGPreLoginApp,__cgpreloginapp section")
    print("PASS __CGPreLoginApp,__cgpreloginapp section: size=%d data=%r"
          % (prelogin[0], prelogin[1]))

    if sig_cmd is None:
        fail("no LC_CODE_SIGNATURE")
    dataoff, datasize = struct.unpack_from("<II", data, sig_cmd + 8)
    sig = data[dataoff:dataoff + datasize]
    smagic, slen, count = struct.unpack_from(">III", sig, 0)
    if smagic != CSMAGIC_EMBEDDED_SIGNATURE:
        fail(f"bad signature superblob magic {smagic:#x}")
    ents = None
    for i in range(count):
        kind, off = struct.unpack_from(">II", sig, 12 + 8 * i)
        if kind == 5:  # CSSLOT_ENTITLEMENTS
            bmagic, blen = struct.unpack_from(">II", sig, off)
            if bmagic != CSMAGIC_ENTITLEMENTS_XML:
                fail(f"entitlements blob magic {bmagic:#x}")
            ents = plistlib.loads(sig[off + 8:off + blen])
    if ents is None:
        fail("no entitlements blob in signature")
    if ents.get("com.apple.private.SkyLight.loginwindow") is not True:
        fail("entitlement com.apple.private.SkyLight.loginwindow missing/false")
    print("PASS entitlement com.apple.private.SkyLight.loginwindow=true")
    tcc = ents.get("com.apple.private.tcc.allow")
    need = {"kTCCServiceListenEvent", "kTCCServicePostEvent", "kTCCServiceScreenCapture"}
    if not isinstance(tcc, list) or not need.issubset(set(tcc)):
        fail(f"com.apple.private.tcc.allow missing {sorted(need - set(tcc or []))}")
    print("PASS entitlement com.apple.private.tcc.allow=%s" % ",".join(sorted(tcc)))
    if ents.get("com.apple.private.screencapturekit.noprompt") is not True:
        fail("entitlement com.apple.private.screencapturekit.noprompt missing/false")
    print("PASS entitlement com.apple.private.screencapturekit.noprompt=true")
    print("PASS %s: x86_64 MH_EXECUTE, section + entitlement present" % sys.argv[1])


main()
