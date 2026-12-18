#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rewrites a thin x86_64 Mach-O's ad hoc code signature with entitlements.

    sign_entitlements.py PROGRAM ENTITLEMENTS.plist

The linker (ld64.lld -adhoc_codesign) already wrote an ad hoc signature, but it
cannot carry entitlements, and Apple's signing tools do not run on Linux. This
script rebuilds the embedded signature: a code directory with SHA-256 page
hashes, empty requirements, and the entitlements as XML and as DER, in the
layout Apple documents in its published Security sources (cs_blobs.h). The
entitlements plist is an XML property list whose values are true.

Reference for the blob layout: m1ga/apfelkern scripts/sign-entitlements.py
(GPL-3.0); this is an independent Cider implementation of the same format.
"""
import hashlib
import plistlib
import struct
import sys

PAGE = 4096
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_ENTITLEMENTS_XML = 0xFADE7171
CSMAGIC_ENTITLEMENTS_DER = 0xFADE7172
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D


def blob(magic, body):
    return struct.pack(">II", magic, 8 + len(body)) + body


def der_len(n):
    if n < 128:
        return bytes([n])
    if n < 256:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 255])


def der(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def der_entitlements(ents):
    items = b""
    for key in sorted(ents):
        value = ents[key]
        if value is True:
            encoded = der(0x01, b"\xff")  # BOOLEAN true
        elif isinstance(value, str):
            encoded = der(0x0C, value.encode())  # UTF8String
        elif isinstance(value, list) and all(isinstance(v, str) for v in value):
            encoded = der(0x30, b"".join(der(0x0C, v.encode()) for v in value))
        else:
            sys.exit(f"sign_entitlements.py: {key}: unsupported value {value!r}")
        items += der(0x30, der(0x0C, key.encode()) + encoded)
    return der(0x70, der(0x02, b"\x01") + der(0xB0, items))


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    path, ents_path = sys.argv[1:]
    data = bytearray(open(path, "rb").read())
    xml = open(ents_path, "rb").read()
    ents = plistlib.loads(xml)

    magic, _, _, _, ncmds, _, _, _ = struct.unpack_from("<8I", data, 0)
    if magic != 0xFEEDFACF:
        sys.exit("sign_entitlements.py: not a thin 64-bit Mach-O")

    at = 32
    sig = linkedit = text = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == LC_CODE_SIGNATURE:
            sig = at
        elif cmd == LC_SEGMENT_64:
            name = bytes(data[at + 8:at + 24]).rstrip(b"\0")
            if name == b"__LINKEDIT":
                linkedit = at
            elif name == b"__TEXT":
                text = at
        at += size
    if sig is None or linkedit is None or text is None:
        sys.exit("sign_entitlements.py: no linker signature to replace")

    dataoff, _ = struct.unpack_from("<II", data, sig + 8)
    old = bytes(data[dataoff:])
    cd = old.find(b"\xfa\xde\x0c\x02")
    ident_off = struct.unpack_from(">I", old, cd + 20)[0]
    ident = old[cd + ident_off:old.index(b"\0", cd + ident_off)] + b"\0"

    reqs = blob(CSMAGIC_REQUIREMENTS, struct.pack(">I", 0))
    ents_blob = blob(CSMAGIC_ENTITLEMENTS_XML, xml)
    der_blob = blob(CSMAGIC_ENTITLEMENTS_DER, der_entitlements(ents))

    nspecial, ncode = 7, (dataoff + PAGE - 1) // PAGE
    header = 88
    hash_off = header + len(ident) + nspecial * 32
    cd_len = hash_off + ncode * 32
    total = 12 + 4 * 8 + cd_len + len(reqs) + len(ents_blob) + len(der_blob)
    total = (total + 15) & ~15

    # Update the load command's size and __LINKEDIT's sizes before hashing, so
    # the page hashes cover the final headers.
    struct.pack_into("<I", data, sig + 12, total)
    _, _, lfile, _ = struct.unpack_from("<QQQQ", data, linkedit + 24)
    fsize = dataoff + total - lfile
    struct.pack_into("<Q", data, linkedit + 32, (fsize + PAGE - 1) & ~(PAGE - 1))
    struct.pack_into("<Q", data, linkedit + 48, fsize)
    del data[dataoff:]

    special = [b"\0" * 32] * nspecial
    special[2 - 1] = hashlib.sha256(reqs).digest()
    special[5 - 1] = hashlib.sha256(ents_blob).digest()
    special[7 - 1] = hashlib.sha256(der_blob).digest()
    tfile, tsize = struct.unpack_from("<QQ", data, text + 40)
    body = struct.pack(
        ">IIIIIIIBBBBIIIIQQQQ",
        0x20400,  # version
        0x2,      # flags: CS_ADHOC
        hash_off,
        header,
        nspecial,
        ncode,
        dataoff,  # codeLimit
        32,       # hashSize
        2,        # hashType: SHA-256
        0,        # platform
        12,       # pageSize (log2 4096)
        0, 0, 0, 0,
        0,        # codeLimit64
        tfile, tsize, 1,  # execSegBase / Limit / Flags
    )
    body += ident + b"".join(reversed(special))
    body += b"".join(
        hashlib.sha256(bytes(data[i:i + PAGE])).digest() for i in range(0, dataoff, PAGE)
    )
    code_dir = blob(CSMAGIC_CODEDIRECTORY, body)
    assert len(code_dir) == cd_len, (len(code_dir), cd_len)

    parts = [(0, code_dir), (2, reqs), (5, ents_blob), (7, der_blob)]
    index, blobs, off = b"", b"", 12 + 8 * len(parts)
    for kind, b in parts:
        index += struct.pack(">II", kind, off)
        blobs += b
        off += len(b)
    sigdata = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, off, len(parts)) + index + blobs
    data += sigdata + b"\0" * (total - len(sigdata))
    open(path, "wb").write(data)


main()
