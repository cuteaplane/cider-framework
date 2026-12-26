#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic main-CLI architecture, argument and prepared-session regression."""
import argparse
import fcntl
import hashlib
import platform  # keep stdlib platform before importing fixture package
import plistlib
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/ports/UnRosetta2"))
import dynamic
import guest
sys.path.pop(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--arm", choices=("ON", "OFF"), required=True)
    parser.add_argument("--session-tool", type=Path)
    parser.add_argument("--fwprep", type=Path, help="optional offline Go writer for end-to-end synthetic descriptor test")
    opts = parser.parse_args()
    runner = opts.runner.resolve()

    def run(args, status, stdout=b"", diagnostic=b""):
        result = subprocess.run([str(runner), *args], capture_output=True, timeout=15)
        assert (result.returncode, result.stdout) == (status, stdout), (args, result)
        assert diagnostic in result.stderr, (args, result)
        assert result.stderr.count(b"Welcome to Cider Framework") == 1, result.stderr

    run(["--help"], 0, diagnostic=b"--arch x86_64|arm64e")
    run(["--help"], 0, diagnostic=b"--require-pointer-authentication")
    run(["--arch", "arm64e", "--require-pointer-authentication"], 2,
        diagnostic=b"genuine pointer authentication is unsupported")
    run(["--arch", "aarch64", "/dev/null"], 2, diagnostic=b"invalid --arch")
    run(["--arch=x86_64", "--arch=arm64e", "/dev/null"], 2, diagnostic=b"repeated --arch")
    run(["--arch", "x86_64", "/dev/null"], 2, diagnostic=b"--root")
    version_blob = plistlib.dumps({"ProductBuildVersion": "synthetic", "ProductVersion": "99.0"})

    def record(path, uuid=None, subtype=2):
        if uuid is None:
            uuid = dynamic._format_uuid(dynamic.CACHE_MAIN_UUID)
        path.write_text(f"version=1\narch=arm64e\nbuild=synthetic\ndyld_subtype={subtype}\ncache_uuid={uuid.upper()}\nversion_sha256={hashlib.sha256(version_blob).hexdigest()}\n")
        path.chmod(0o600)

    if opts.arm == "OFF":
        run(["--arch", "arm64e", "--", "/dev/null"], 2, diagnostic=b"CIDER_BUILD_UNROSETTA2=ON")
        # A marked ARM-only session must also reject accidental default Intel
        # dispatch when the ARM backend is not compiled into this binary.
        with tempfile.TemporaryDirectory(prefix="cider-off-marker-") as tmp:
            session = Path(tmp) / "cider-marked"
            session.mkdir(mode=0o700)
            (session / "root").mkdir(mode=0o755)
            record(session / "guest.materials")
            run(["--session-dir", str(session), "--dyld", "--", "/bin/app"], 4,
                diagnostic=b"architecture arm64e conflicts")
        return

    with tempfile.TemporaryDirectory(prefix="cider-arch-") as tmp:
        base = Path(tmp)
        static_session = base / "cider-static"
        static_session.mkdir(mode=0o700)
        static_root = static_session / "root"
        static_root.mkdir(mode=0o700)
        static_path = static_root / "static.macho"
        static_blob = guest.build_hello()
        static_path.write_bytes(static_blob)
        run(["--arch=arm64e", "--require-pointer-authentication",
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"genuine pointer authentication is unsupported")
        run(["--arch=arm64e", "--", str(static_path)], 2,
            diagnostic=b"requires --session-dir")
        run(["--arch=arm64e", "--session-dir", str(static_session), "--",
             "static.macho"], 2, diagnostic=b"absolute session-root path")
        run(["--arch=arm64e", "--session-dir", str(static_session), "--",
             "/static.macho"], 0, b"Hello, UnRosetta2!\n")
        assert static_path.read_bytes() == static_blob
        # Desktop/device options use the script's spelling and are refused for
        # static execution (they need --dyld) and session-less sockets.
        sockets = static_session / "sockets"
        sockets.mkdir(mode=0o700)
        run(["--arch=arm64e", "--panel-socket", str(sockets / "panel.sock"),
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"device and desktop options require --dyld")
        run(["--arch=arm64e", "--panel", "1280x800@280",
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"device and desktop options require --dyld")
        run(["--arch=arm64e", "--gpu", "/tmp/cider-gpu-not-used.sock",
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"device and desktop options require --dyld")
        run(["--arch=arm64e", "--panel", "320x199",
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"invalid --panel value")
        run(["--arch=arm64e", "--refresh", "10",
             "--session-dir", str(static_session), "--", "/static.macho"], 2,
            diagnostic=b"invalid --refresh value")
        root = base / "source"
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        args = ("--arch", "-flag")
        marker = b"unified ARM64e CLI\n"
        files = dynamic._main_dyld_files(marker, args)
        for name, data in files.items():
            p = root / name.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o755)
        before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        run(["--arch", "arm64e", "--root", str(root), "--dyld", "--", "/bin/app", *args], 0, marker)
        run(["--arch", "arm64e", "--panel-socket", str(sockets / "panel.sock"),
             "--root", str(root), "--dyld", "--", "/bin/app"], 2,
            diagnostic=b"require --session-dir")
        run(["--arch", "arm64e", "--root", str(root), "--", str(static_path)], 2, diagnostic=b"requires --dyld")
        run(["--arch", "arm64e", "--boot-mode", "launchd", "--root", str(root), "--dyld", "--", "/sbin/launchd"], 1, diagnostic=b"unrosetta2: /sbin/launchd: No such file or directory")
        run(["--arch", "arm64e", "--load-only", "--root", str(root), "--dyld", "--", "/bin/app"], 2, diagnostic=b"not implemented")

        session = base / "cider-synthetic"
        session.mkdir(mode=0o700)
        (session / "root").mkdir(mode=0o755)
        (session / "root").chmod(0o755)
        for name, data in files.items():
            p = session / "root" / name.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o755)
        cmd = ["--arch", "arm64e", "--session-dir", str(session), "--dyld", "--", "/bin/app", *args]
        run(cmd, 0, marker)
        assert not (session / "root/System/Library/Caches/idroid/identity").exists()
        intel_marker = session / "root/.cider-prepared"
        intel_marker.touch()
        run(cmd, 4, diagnostic=b"Intel desktop prepared marker")
        intel_marker.unlink()
        with (session / ".session.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run(cmd, 4, diagnostic=b"held")
        run(["--arch", "arm64e", "--root", str(root), "--session-dir", str(session),
             "--dyld", "--", "/bin/app", *args], 0, marker)
        # Marked sessions take material identity from the descriptor, never
        # from a second path guessed by the command line. Malformed and
        # mismatching records cannot fall back to legacy execution.
        marker_file = session / "guest.materials"
        version_file = session / "root/System/Library/CoreServices/SystemVersion.plist"
        version_file.parent.mkdir(parents=True, exist_ok=True)
        version_file.write_bytes(version_blob)
        marker_file.write_text("invalid descriptor")
        marker_file.chmod(0o600)
        run(cmd, 4, diagnostic=b"invalid private session guest.materials")
        record(marker_file)
        run(["--session-dir", str(session), "--dyld", "--", "/bin/app", *args],
            4, diagnostic=b"architecture arm64e conflicts")
        run(cmd, 1, diagnostic=b"cache UUID mismatch")
        cache_files = dynamic.build_cache_files(with_subcache=True, with_v4=True)
        cache = dynamic._cache_expect(with_subcache=True, with_v4=True)
        marked_files = dynamic._main_dyld_files(marker, args, cache=cache, cache_files=cache_files)
        for name, data in marked_files.items():
            p = session / "root" / name.lstrip("/")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o755)
        run(cmd, 0, marker)  # actual dyld subtype and mapped cache UUID match
        version_file.write_bytes(b"stale version")
        run(cmd, 4, diagnostic=b"version plist digest mismatch")
        version_file.write_bytes(version_blob)
        record(marker_file, subtype=0)
        run(cmd, 1, diagnostic=b"dyld subtype mismatch")
        record(marker_file, uuid="DEADBEEF-0000-0000-0000-000000000001")
        run(cmd, 1, diagnostic=b"cache UUID mismatch")
        marker_file.unlink()
        foreign = base / "outside-record"
        record(foreign)
        marker_file.symlink_to(foreign)
        before_meta = foreign.read_bytes()
        run(cmd, 4, diagnostic=b"cannot open private session guest.materials")
        assert foreign.read_bytes() == before_meta
        marker_file.unlink()

        fake = base / "cider-invalid"
        fake.mkdir(mode=0o700)
        (fake / "root").symlink_to(root)
        run(["--arch", "arm64e", "--session-dir", str(fake), "--dyld", "--", "/bin/app", *args],
            4, diagnostic=b"real directory")
        if opts.session_tool:
            tool = str(opts.session_tool.resolve())
            created = subprocess.run([tool, "create", "--base", str(base / "sessions"),
                                      "--source", str(root), "--disk-base", str(base / "disks")],
                                     capture_output=True, check=True, text=True, timeout=15)
            prepared = Path(created.stdout.strip())
            result = subprocess.run([tool, "run", "--session", str(prepared),
                                     "--timeout", "10000", "--", str(runner), "--arch", "arm64e",
                                     "--session-dir", str(prepared), "--dyld", "--", "/bin/app", *args],
                                    capture_output=True, timeout=15)
            assert result.returncode == 0, (result, (prepared / "logs/child.err").read_bytes())
            assert result.stdout == b"exit 0 signaled 0 timeout 0\n", result
            assert (prepared / "logs/child.out").read_bytes() == marker
            assert (prepared / "logs/child.err").read_bytes().count(b"Welcome to Cider Framework") == 1
            subprocess.run([tool, "destroy", str(prepared)], check=True, timeout=15)
        if opts.fwprep:
            if not opts.session_tool:
                raise ValueError("--fwprep roundtrip also needs --session-tool")
            source = base / "marked-source"
            source.mkdir(mode=0o755)
            source.chmod(0o755)
            all_files = dict(marked_files, **{"/System/Library/CoreServices/SystemVersion.plist": version_blob})
            for name, data in all_files.items():
                p = source / name.lstrip("/")
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
                p.chmod(0o755)
            created = subprocess.run([tool, "create", "--base", str(base / "sessions"),
                                     "--source", str(source), "--disk-base", str(base / "disks")],
                                    capture_output=True, check=True, text=True, timeout=15)
            prepared = Path(created.stdout.strip())
            prep = subprocess.run([str(opts.fwprep.resolve()), "prepare-session", "-arch", "arm64e",
                                   "-root", str(source), "-session-dir", str(prepared)],
                                  capture_output=True, timeout=15)
            assert prep.returncode == 0, prep
            # The marker is generated by the real Go writer, then interpreted
            # by the actual C++ CLI and loader, not the Python helper.
            assert (prepared / "guest.materials").is_file()
            assert not (source / "guest.materials").exists()
            run(["--arch", "arm64e", "--session-dir", str(prepared), "--dyld", "--", "/bin/app", *args], 0, marker)
            subprocess.run([tool, "destroy", str(prepared)], check=True, timeout=15)
        assert before == {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}

    print("ARM64e runner: unified CLI, read-only root, prepared session and refusal tests passed")


if __name__ == "__main__":
    main()
