#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate and merge Cider's Linux x86_64 kernel configuration.

The hard requirements mirror the existing images/linux boot/guest harness and
initrd manifest: initramfs gzip, devtmpfs/proc/sysfs/tmpfs, ext4 and virtio-blk
for the read-only guest image, 8250 serial console, ACPI poweroff, x86_64 with
4 KiB pages, OverlayFS (builtin `y` or module `m`), and the base features used
by the unprivileged test children.  Optional desktop/runtime capabilities are
reported as warnings only.

Subcommands:
  check --config PATH [--json-out PATH] [--tsv-out PATH]
  merge --base PATH --fragment PATH --out PATH
"""

import argparse
import json
import os
import re
import sys

# (symbol, allowed values, description, optional-if-symbol-absent)
REQUIRED_OPTIONS = [
    ("CONFIG_64BIT", ("y",), "64-bit kernel", False),
    ("CONFIG_X86_64", ("y",), "x86_64 architecture (SUD, 4 KiB pages)", False),
    ("CONFIG_PAGE_SIZE_4KB", ("y",), "4 KiB host page size", True),
    ("CONFIG_BLK_DEV_INITRD", ("y",), "initramfs support", False),
    ("CONFIG_RD_GZIP", ("y",), "gzip initrd decompression (initrd.img.gz)", False),
    ("CONFIG_DEVTMPFS", ("y",), "devtmpfs /dev", False),
    ("CONFIG_PROC_FS", ("y",), "/proc filesystem", False),
    ("CONFIG_SYSFS", ("y",), "/sys filesystem", False),
    ("CONFIG_TMPFS", ("y",), "tmpfs /run and /tmp", False),
    ("CONFIG_EXT4_FS", ("y",), "read-only ext4 guest image", False),
    ("CONFIG_BINFMT_ELF", ("y",), "ELF probes and cider binaries", False),
    ("CONFIG_BINFMT_SCRIPT", ("y",), "BusyBox #!/bin/sh /init", False),
    ("CONFIG_MULTIUSER", ("y",), "unprivileged uid/gid 1000 children", False),
    ("CONFIG_TTY", ("y",), "TTY/serial console", False),
    ("CONFIG_PRINTK", ("y",), "kernel console messages", False),
    ("CONFIG_SERIAL_8250", ("y",), "8250/16550 UART driver", False),
    ("CONFIG_SERIAL_8250_CONSOLE", ("y",), "console=ttyS0 support", False),
    ("CONFIG_BLOCK", ("y",), "block layer", False),
    ("CONFIG_BLK_DEV", ("y",), "block devices", False),
    ("CONFIG_PCI", ("y",), "QEMU q35 PCI bus", False),
    ("CONFIG_ACPI", ("y",), "QEMU q35 ACPI poweroff", False),
    ("CONFIG_VIRTIO", ("y",), "virtio bus", False),
    ("CONFIG_VIRTIO_PCI", ("y",), "virtio-pci transport", False),
    ("CONFIG_VIRTIO_BLK", ("y",), "virtio-blk /dev/vda", False),
    ("CONFIG_SECCOMP", ("y",), "seccomp (existing manifest requirement)", False),
]

OVERLAY_OPTION = (
    "CONFIG_OVERLAY_FS",
    ("y", "m"),
    "OverlayFS upper/work on tmpfs (y builtin or m module)",
)

RECOMMENDED_OPTIONS = [
    ("CONFIG_MEMFD_CREATE", ("y",), "Cider panel memfd zero-copy display"),
    ("CONFIG_FUSE_FS", ("y",), "apfsroot read-only FUSE root"),
    ("CONFIG_NAMESPACES", ("y",), "bwrap --unshare-* desktop overlay"),
    ("CONFIG_USER_NS", ("y",), "unprivileged user namespaces for bwrap"),
    ("CONFIG_SECCOMP_FILTER", ("y",), "bwrap seccomp filter"),
    ("CONFIG_UNIX", ("y",), "panel/host Unix sockets and SCM_RIGHTS"),
    ("CONFIG_NET", ("y",), "network stack for Cider --net"),
    ("CONFIG_TMPFS_XATTR", ("y",), "overlayfs xattrs on tmpfs upper"),
    ("CONFIG_TMPFS_POSIX_ACL", ("y",), "overlayfs ACL copy-up on tmpfs"),
]

CONFIG_ASSIGN_RE = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
CONFIG_NOTSET_RE = re.compile(r"^# (CONFIG_[A-Za-z0-9_]+) is not set$")
PAGE_SIZE_RE = re.compile(r"^CONFIG_PAGE_SIZE_([0-9A-Z]+)KB$")


def parse_config(path):
    """Return {CONFIG_SYMBOL: value} with the last definition winning."""
    values = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        raise ValueError("cannot read config %s: %s" % (path, exc))
    for raw in lines:
        line = raw.strip()
        m = CONFIG_ASSIGN_RE.match(line)
        if m:
            values[m.group(1)] = m.group(2).strip()
            continue
        m = CONFIG_NOTSET_RE.match(line)
        if m:
            values[m.group(1)] = "n"
    return values


def actual_or_unset(values, symbol):
    return values.get(symbol)


def check_values(values):
    errors = []
    warnings = []
    required_report = {}

    for symbol, allowed, description, optional in REQUIRED_OPTIONS:
        actual = values.get(symbol)
        if actual is None and optional:
            ok = True
            note = "symbol absent (x86_64 is fixed 4 KiB)"
        else:
            ok = actual in allowed
            note = ""
        required_report[symbol] = {
            "expected": list(allowed),
            "actual": actual,
            "ok": ok,
            "optional_if_absent": optional,
            "description": description,
        }
        if not ok:
            errors.append(
                "%s: expected %s, got %s (%s)"
                % (
                    symbol,
                    " or ".join(allowed),
                    actual if actual is not None else "unset",
                    description,
                )
            )

    # Guard against any non-4 KiB page-size choice in newer kernels.
    for symbol, value in sorted(values.items()):
        if PAGE_SIZE_RE.match(symbol) and symbol != "CONFIG_PAGE_SIZE_4KB" and value == "y":
            errors.append(
                "%s=y: only 4 KiB pages are supported by Cider's sparse VM" % symbol
            )

    # OverlayFS: builtin y or loadable m (m requires CONFIG_MODULES=y).
    overlay_actual = values.get(OVERLAY_OPTION[0])
    overlay_mode = "missing"
    overlay_ok = False
    if overlay_actual == "y":
        overlay_ok = True
        overlay_mode = "builtin"
    elif overlay_actual == "m":
        if values.get("CONFIG_MODULES") == "y":
            overlay_ok = True
            overlay_mode = "module"
        else:
            errors.append(
                "CONFIG_OVERLAY_FS=m requires CONFIG_MODULES=y (or use CONFIG_OVERLAY_FS=y builtin)"
            )
    else:
        errors.append(
            "CONFIG_OVERLAY_FS: expected y (builtin) or m (module), got %s (OverlayFS is required for the read-only guest root)"
            % (overlay_actual if overlay_actual is not None else "unset")
        )
    required_report[OVERLAY_OPTION[0]] = {
        "expected": list(OVERLAY_OPTION[1]),
        "actual": overlay_actual,
        "ok": overlay_ok,
        "optional_if_absent": False,
        "description": OVERLAY_OPTION[2],
    }

    recommended_report = {}
    for symbol, allowed, description in RECOMMENDED_OPTIONS:
        actual = values.get(symbol)
        ok = actual in allowed
        recommended_report[symbol] = {
            "expected": list(allowed),
            "actual": actual,
            "ok": ok,
            "description": description,
        }
        if not ok:
            warnings.append(
                "%s: recommended %s, got %s (%s)"
                % (
                    symbol,
                    " or ".join(allowed),
                    actual if actual is not None else "unset",
                    description,
                )
            )

    return {
        "ok": len(errors) == 0,
        "overlay": overlay_mode,
        "required": required_report,
        "recommended": recommended_report,
        "errors": errors,
        "warnings": warnings,
    }


def write_tsv(path, values):
    rows = []
    for symbol, allowed, _description, optional in REQUIRED_OPTIONS:
        if optional and values.get(symbol) is None:
            continue
        actual = values.get(symbol)
        want = allowed[0]
        key = "%s=%s" % (symbol, want)
        rows.append((key, "match" if actual == want else "got=%s" % (actual if actual is not None else "unset")))
    symbol, allowed, _description = OVERLAY_OPTION
    actual = values.get(symbol)
    want = actual if actual in allowed else "y"
    rows.append(("%s=%s" % (symbol, want), "match" if actual == want else "got=%s" % (actual if actual is not None else "unset")))
    with open(path, "w", encoding="utf-8") as f:
        for key, value in rows:
            f.write("%s\t%s\n" % (key, value))


def cmd_check(args):
    try:
        values = parse_config(args.config)
    except ValueError as exc:
        print("KERNEL-CONFIG ERROR: %s" % exc, file=sys.stderr)
        return 2

    report = check_values(values)
    report["config"] = os.path.abspath(args.config)

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.tsv_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.tsv_out)), exist_ok=True)
        write_tsv(args.tsv_out, values)

    if not args.quiet:
        for warning in report["warnings"]:
            print("KERNEL-CONFIG WARN: %s" % warning)
        for error in report["errors"]:
            print("KERNEL-CONFIG ERROR: %s" % error)
        print(
            "KERNEL-CONFIG %s config=%s overlay=%s required=%d recommended_warnings=%d"
            % (
                "PASS" if report["ok"] else "FAIL",
                report["config"],
                report["overlay"],
                len(REQUIRED_OPTIONS) + 1,
                len(report["warnings"]),
            )
        )
    return 0 if report["ok"] else 1


def canonical_fragment_line(symbol, raw_value):
    if raw_value == "n":
        return "# %s is not set" % symbol
    return "%s=%s" % (symbol, raw_value)


def cmd_merge(args):
    try:
        with open(args.base, "r", encoding="utf-8", errors="replace") as f:
            base_lines = f.readlines()
    except OSError as exc:
        print("KERNEL-CONFIG ERROR: cannot read base config %s: %s" % (args.base, exc), file=sys.stderr)
        return 2
    try:
        with open(args.fragment, "r", encoding="utf-8", errors="replace") as f:
            fragment_lines = f.readlines()
    except OSError as exc:
        print("KERNEL-CONFIG ERROR: cannot read fragment %s: %s" % (args.fragment, exc), file=sys.stderr)
        return 2

    overrides = {}
    for lineno, raw in enumerate(fragment_lines, 1):
        line = raw.strip()
        if not line or (line.startswith("#") and not CONFIG_NOTSET_RE.match(line)):
            continue
        m = CONFIG_ASSIGN_RE.match(line)
        if m:
            overrides[m.group(1)] = canonical_fragment_line(m.group(1), m.group(2).strip())
            continue
        m = CONFIG_NOTSET_RE.match(line)
        if m:
            overrides[m.group(1)] = line
            continue
        print(
            "KERNEL-CONFIG ERROR: malformed fragment line %s:%d: %s"
            % (args.fragment, lineno, line),
            file=sys.stderr,
        )
        return 2

    out_lines = []
    for raw in base_lines:
        line = raw.strip()
        symbol = None
        m = CONFIG_ASSIGN_RE.match(line)
        if m:
            symbol = m.group(1)
        else:
            m = CONFIG_NOTSET_RE.match(line)
            if m:
                symbol = m.group(1)
        if symbol is not None and symbol in overrides:
            continue
        out_lines.append(raw)
    if out_lines and not out_lines[-1].endswith("\n"):
        out_lines[-1] += "\n"
    for symbol in overrides:
        out_lines.append(overrides[symbol] + "\n")

    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(out_lines)
    os.replace(tmp, args.out)
    print("KERNEL-CONFIG MERGED %d symbols from %s into %s" % (len(overrides), args.fragment, args.out))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    pc = sub.add_parser("check", help="validate required kernel capabilities")
    pc.add_argument("--config", required=True, help="kernel .config or config fragment")
    pc.add_argument("--json-out", help="write machine-readable report to this path")
    pc.add_argument("--tsv-out", help="write manifest required_options TSV to this path")
    pc.add_argument("--quiet", action="store_true", help="suppress text output (exit code only)")
    pc.set_defaults(func=cmd_check)

    pm = sub.add_parser("merge", help="override base .config lines with a fragment")
    pm.add_argument("--base", required=True, help="base .config to read")
    pm.add_argument("--fragment", required=True, help="Kconfig fragment to merge last")
    pm.add_argument("--out", required=True, help="merged .config to write")
    pm.set_defaults(func=cmd_merge)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
