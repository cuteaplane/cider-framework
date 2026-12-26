#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent G1/G2 audit for the Cider upstream-kernel integration.

Checks, in order:
  1. Source provenance: every source file compiled into the
     `cider_upstream_kernel_objs` target resolves to <repo>/kernel/<name>.cpp
     (never a copy under ports/), and the set matches the canonical manifest.
  2. Upstream byte identity: validates the locked tree and per-unit hashes,
     the manifest's minimum unchanged count and every direct unit.
  3. Merged object / ELF strong symbols: requires real strong definitions of
     idroid::trap::bsd, idroid::trap::mach, idroid::ipc::mach_msg,
     idroid::mig::serve and idroid::iokit::serve, rejects duplicate strong
     symbols in the merged relocatable object, and checks that no old
     B5/D3/D4/minimal bridge objects were linked.

Exit status: 0 if no FAIL results, 1 otherwise. WARN/SKIP do not fail unless
`--strict` is given.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Same-name adapters need explicit provenance plus content validation, not a
# blanket filename exception. This namespace belongs to the separate runtime.
INDEPENDENT_SAME_NAMES = {
    "ports/unrosetta2/bsd.cpp": "namespace cider::unrosetta2::bsd",
}

DEFAULT_UPSTREAM = Path(
    "/home/cuteaplane/.gemini/antigravity/scratch/weishu-idroid-ikernel/iDroid/kernel"
)

# Required strong symbols and the upstream source that must provide them.
REQUIRED_SYMBOLS = {
    "idroid::trap::bsd": "bsd.cpp",
    "idroid::trap::mach": "mach.cpp",
    "idroid::ipc::mach_msg": "ipc.cpp",
    "idroid::mig::serve": "mig.cpp",
    "idroid::iokit::serve": "iokit.cpp",
    "idroid::kevent::kqueue_create": "kevent.cpp",
}

FORBIDDEN_LINK_PATTERNS = [
    (re.compile(r"(?:^|/)bridge/(?:minimal|darwin)(?:/|$)"), "old bridge object path"),
    (re.compile(r"minimal_bridge"), "minimal bridge object"),
    (re.compile(r"darwin_bridge"), "darwin bridge object"),
    (re.compile(r"cider_bridge_minimal"), "cider_bridge_minimal"),
    (re.compile(r"cider_bridge_darwin"), "cider_bridge_darwin"),
    (re.compile(r"cider_runner_core"), "old runner core"),
    (re.compile(r"dyld-(?:D3|D4)\b"), "D3/D4 experiment build path"),
    (re.compile(r"(?:^|/)(?:B5|D3|D4)(?:/|$)"), "B5/D3/D4 experiment path"),
    (re.compile(r"--unresolved-symbols[= ]ignore|--allow-shlib-undefined|-z\s+undefs"),
     "ignored undefined symbols link option"),
]

FORBIDDEN_ELF_SYMBOL_PREFIXES = [
    "cider::bridge::minimal::",
    "cider::bridge::darwin::",
]


class Audit:
    def __init__(self, strict: bool = False):
        self.results: list[dict] = []
        self.strict = strict

    def add(self, status: str, check: str, detail: str = "", **extra):
        self.results.append({"status": status, "check": check, "detail": detail, **extra})
        line = f"[{status:4}] {check}"
        if detail:
            line += f": {detail}"
        print(line)

    def fail(self, check: str, detail: str = "", **extra):
        self.add("FAIL", check, detail, **extra)

    def warn(self, check: str, detail: str = "", **extra):
        self.add("WARN", check, detail, **extra)

    def ok(self, check: str, detail: str = "", **extra):
        self.add("PASS", check, detail, **extra)

    def skip(self, check: str, detail: str = "", **extra):
        self.add("SKIP", check, detail, **extra)

    def final_status(self) -> int:
        fails = [r for r in self.results if r["status"] == "FAIL"]
        warns = [r for r in self.results if r["status"] == "WARN"]
        if fails or (self.strict and warns):
            return 1
        return 0


def load_manifest(audit: Audit, repo: Path, upstream: Path) -> dict | None:
    path = repo / "ports/upstream/manifest/upstream_manifest.json"
    # Check the stored lock against the canonical generator and Git-backed
    # upstream data, not merely against hand-edited counts in the JSON.
    cp = run([sys.executable, "-B", str(path.with_name("generate_manifest.py")),
              "--check", "--upstream", str(upstream.parent), "--output", str(path)])
    if cp.returncode:
        audit.fail("manifest.canonical_lock", (cp.stderr or cp.stdout).strip())
        return None
    try:
        m = json.loads(path.read_text())
        rows = m["sources"]
        policy = m["policy"]
        direct = [r for r in rows if r["classification"] == "direct"]
        patched = [r for r in rows if r["classification"] == "patched"]
        units = rows + m["excluded"]
        names = [r["name"] for r in units]
        if (m["schema_version"] != 1 or m["source_root"] != "kernel" or
                m["compile_target"] != "cider_upstream_kernel_objs" or
                not all(policy[k] is True for k in ("compile_in_place", "no_ports_copies",
                                                     "direct_byte_identical_required")) or
                m["counts"] != {"compiled_total": len(rows), "direct": len(direct),
                                "patched": len(patched), "excluded": len(m["excluded"]),
                                "upstream_units_total": len(units)} or
                len(names) != len(set(names)) or len(direct) + len(patched) != len(rows) or
                not rows or any(Path(n).name != n for n in names) or
                any(r["path"] != f"kernel/{r['name']}" or
                    not re.fullmatch(r"[0-9a-f]{40}", r["upstream_blob_sha1"]) for r in units) or
                any(not r["name"].endswith(".cpp") for r in rows) or
                any(r["patch_reason"] is not None or r["owner"] != "none" for r in direct) or
                any(not r["patch_reason"] or r["owner"] in ("", "none") for r in patched) or
                not len(direct) <= policy["min_byte_identical_cpp"] <= len(rows)):
            raise ValueError("manifest classification, counts, paths or policy inconsistent")
    except (KeyError, TypeError, ValueError, OSError) as exc:
        audit.fail("manifest.canonical_lock", str(exc))
        return None
    audit.ok("manifest.canonical_lock",
             f"{len(rows)} compiled, {len(direct)} direct, {len(patched)} documented patches")
    return m


def expected_sources(manifest: dict) -> list[str]:
    return [r["name"] for r in manifest["sources"]]


# Lexical comparison ignoring whitespace and comments, but retaining string
# and character tokens. This is a copy guard, not a C++ parser.
CPP_TOKEN = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"""[A-Za-z_][A-Za-z_0-9]*|[0-9][A-Za-z_0-9.]*|[^\s]""", re.S
)


def implementation_tokens(text: str) -> tuple[str, ...]:
    return tuple(m.group() for m in CPP_TOKEN.finditer(text)
                 if not m.group().startswith(("//", "/*")))


def token_digest(tokens: tuple[str, ...]) -> str:
    return hashlib.sha256("\0".join(tokens).encode()).hexdigest()


def token_windows(tokens: tuple[str, ...], width: int) -> set[tuple[str, ...]]:
    return {tokens[i:i + width] for i in range(len(tokens) - width + 1)}


def copy_evidence(a: tuple[str, ...], b: tuple[str, ...]) -> str | None:
    if a == b:
        return "token-identical implementations"
    # A long verbatim implementation block is suspicious even if more code
    # was added around it. Also catch near-copies with small mechanical edits.
    if token_windows(a, 128) & token_windows(b, 128):
        return "shared block of 128 consecutive implementation tokens"
    old, new = token_windows(a, 12), token_windows(b, 12)
    smaller = min(len(old), len(new))
    if smaller >= 64 and len(old & new) / smaller >= 0.70:
        return "70% or more of the smaller implementation's 12-token windows match"
    return None


def check_ports_copies(audit: Audit, repo: Path, upstream: Path, manifest: dict):
    # Reject byte/token-identical copies of *any* canonical kernel source,
    # including renamed files. Same-name adapters must additionally have
    # reviewed provenance and no substantial matching implementation content.
    canonical = {}
    hashes = {}
    digests = {}
    git = shutil.which("git")
    for row in manifest["sources"]:
        name = row["name"]
        current = repo / row["path"]
        locked_hash = row["upstream_blob_sha1"]
        original = upstream / name
        if not current.is_file():
            audit.fail("sources.no_ports_copies", f"canonical source missing: {current}")
            return
        if original.is_file() and git_blob_sha1(original) == locked_hash:
            locked_text = original.read_text(encoding="utf-8")
        else:
            locked_text = None
            if git:
                for source in (repo, upstream.parent):
                    cp = run([git, "-C", str(source), "cat-file", "blob", locked_hash])
                    if not cp.returncode:
                        locked_text = cp.stdout
                        break
            if locked_text is None:
                audit.fail("sources.no_ports_copies", f"cannot inspect locked upstream blob for {name}")
                return
        candidates = [("locked " + name, implementation_tokens(locked_text)),
                      ("current " + name, implementation_tokens(current.read_text(encoding="utf-8")))]
        canonical[name] = candidates
        hashes[locked_hash] = "locked " + name
        hashes[git_blob_sha1(current)] = "current " + name
        for label, tokens in candidates:
            digests[token_digest(tokens)] = label

    copies = []
    independent = []
    for path in sorted((repo / "ports").rglob("*.cpp")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo).as_posix()
        tokens = implementation_tokens(path.read_text(encoding="utf-8"))
        duplicate = hashes.get(git_blob_sha1(path)) or digests.get(token_digest(tokens))
        if duplicate:
            copies.append(f"{rel}: identical implementation of {duplicate}")
            continue
        if path.name not in canonical:
            continue
        marker = INDEPENDENT_SAME_NAMES.get(rel)
        marker_tokens = implementation_tokens(marker) if marker else ()
        if not marker_tokens or marker_tokens not in token_windows(tokens, len(marker_tokens)):
            copies.append(f"{rel}: same-name source lacks reviewed independent-adapter provenance")
            continue
        for label, candidate in canonical[path.name]:
            evidence = copy_evidence(candidate, tokens)
            if evidence:
                copies.append(f"{rel}: {evidence} ({label})")
                break
        else:
            independent.append(rel)
    if copies:
        audit.fail("sources.no_ports_copies", "; ".join(copies))
    else:
        audit.ok("sources.no_ports_copies",
                 f"no copied canonical implementation under ports/ ({len(canonical)} sources); "
                 f"independent same-name adapters checked: {', '.join(independent) or 'none'}")


def git_blob_sha1(path: Path) -> str:
    data = path.read_bytes()
    header = b"blob %d\0" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def git_tree_sha1(root: Path) -> str:
    """Compute the git tree hash of a directory (no .git entries)."""
    entries: list[tuple[str, bytes]] = []
    for entry in root.iterdir():
        if entry.name == ".git":
            continue
        if entry.is_dir():
            child = git_tree_sha1(entry)
            raw = b"40000 " + entry.name.encode() + b"\0" + bytes.fromhex(child)
            entries.append((entry.name + "/", raw))
        else:
            mode = b"100755" if os.access(entry, os.X_OK) else b"100644"
            sha = bytes.fromhex(git_blob_sha1(entry))
            raw = mode + b" " + entry.name.encode() + b"\0" + sha
            entries.append((entry.name, raw))
    entries.sort(key=lambda item: item[0])
    body = b"".join(raw for _, raw in entries)
    return hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)


def find_kernel_objects(build_dir: Path) -> tuple[list[Path], list[Path]]:
    """Return (kernel_object_dir_objects, all_objects) for the target."""
    obj_root = None
    for candidate in build_dir.rglob("CMakeFiles/cider_upstream_kernel_objs.dir"):
        if candidate.is_dir():
            obj_root = candidate
            break
    if obj_root is None:
        for candidate in build_dir.rglob("*cider_upstream_kernel_objs.dir"):
            if candidate.is_dir():
                obj_root = candidate
                break
    objs: list[Path] = []
    if obj_root is not None:
        objs = sorted(p for p in obj_root.rglob("*.o") if p.is_file())
    return objs, objs


def parse_compile_commands(build_dir: Path, repo: Path):
    cc_path = build_dir / "compile_commands.json"
    if not cc_path.exists():
        return None
    entries = json.loads(cc_path.read_text())
    kernel_entries = []
    for entry in entries:
        file_arg = entry.get("file", "")
        directory = Path(entry.get("directory", build_dir))
        if not Path(file_arg).is_absolute():
            file_path = (directory / file_arg).resolve()
        else:
            file_path = Path(file_arg).resolve()
        command = entry.get("command") or " ".join(entry.get("arguments", []))
        output = entry.get("output")
        if not output:
            m = re.search(r"(?:^|\s)-o\s+(\S+)", command)
            if m:
                output = m.group(1)
        out_path = None
        if output:
            out_path = (directory / output).resolve()
        in_kernel_dir = file_path.is_relative_to((repo / "kernel").resolve())
        in_target = (
            (out_path is not None and "cider_upstream_kernel_objs" in str(out_path))
            or "cider_upstream_kernel_objs" in command
        )
        if in_kernel_dir or in_target:
            kernel_entries.append(
                {
                    "file": file_path,
                    "output": out_path,
                    "command": command,
                    "directory": directory,
                    "in_target": in_target,
                    "raw_file": file_arg,
                }
            )
    return kernel_entries


def check_sources(audit: Audit, repo: Path, build_dir: Path | None,
                  upstream: Path, manifest: dict):
    expected = expected_sources(manifest)
    kernel_dir = (repo / "kernel").resolve()
    ports_dir = (repo / "ports").resolve()

    if build_dir is not None:
        entries = parse_compile_commands(build_dir, repo)
        if entries is None:
            audit.fail(
                "sources.compile_commands",
                f"{build_dir}/compile_commands.json missing; configure with "
                "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
            )
        else:
            if not entries:
                audit.fail(
                    "sources.target_present",
                    "no compile_commands entries for cider_upstream_kernel_objs",
                )
            else:
                bad_paths = []
                bad_names = []
                names = []
                for e in entries:
                    f: Path = e["file"]
                    if f != kernel_dir / f.name or f.is_relative_to(ports_dir):
                        bad_paths.append(str(f))
                    name = f.name
                    names.append(name)
                    if name not in expected:
                        bad_names.append(name)
                if bad_paths:
                    audit.fail(
                        "sources.kernel_only",
                        "sources outside <repo>/kernel/: " + ", ".join(bad_paths),
                    )
                else:
                    audit.ok(
                        "sources.kernel_only",
                        f"all {len(entries)} compiled kernel sources resolve under {kernel_dir}",
                    )
                if bad_names:
                    audit.fail(
                        "sources.expected_set",
                        "unexpected sources: " + ", ".join(sorted(set(bad_names))),
                    )
                missing = sorted(set(expected) - set(names))
                dupes = sorted({n for n in names if names.count(n) > 1})
                if missing:
                    audit.fail(
                        "sources.coverage",
                        f"{len(names)} compiled, missing {len(missing)}: "
                        + ", ".join(missing),
                    )
                elif dupes:
                    audit.fail("sources.duplicates", "duplicate entries: " + ", ".join(dupes))
                else:
                    audit.ok(
                        "sources.coverage",
                        f"all {len(expected)} manifest sources compiled exactly once",
                    )
                # Confirm objects really belong to the target.
                not_target = [str(e["file"]) for e in entries if not e["in_target"]]
                if not_target:
                    audit.fail(
                        "sources.target_membership",
                        "kernel sources compiled outside target: " + ", ".join(not_target),
                    )
                else:
                    audit.ok(
                        "sources.target_membership",
                        "every kernel source object belongs to cider_upstream_kernel_objs",
                    )
                # Verify each output object exists after build.
                missing_objs = [
                    str(e["output"]) for e in entries if e["output"] and not e["output"].exists()
                ]
                if missing_objs:
                    audit.warn(
                        "sources.objects_built",
                        f"{len(missing_objs)} object files not present yet "
                        f"(e.g. {missing_objs[0]})",
                    )
                elif entries:
                    audit.ok("sources.objects_built", f"{len(entries)} object files present")
    else:
        audit.skip("sources.build_dir", "no --build-dir supplied; static source checks only")

    check_ports_copies(audit, repo, upstream, manifest)


def git_commit_kernel_blobs(repo: Path, git: str, commit: str):
    """Resolve <commit>:kernel and its per-file blob hashes from repo's git objects."""
    cp_tree = run([git, "-C", str(repo), "rev-parse", f"{commit}:kernel"])
    if cp_tree.returncode != 0:
        return None, None
    cp_ls = run([git, "-C", str(repo), "ls-tree", "-r", commit, "kernel/"])
    if cp_ls.returncode != 0:
        return cp_tree.stdout.strip(), None
    blobs = {}
    for line in cp_ls.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, path = line.split("\t", 1)
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            blobs[Path(path).name] = parts[2]
    return cp_tree.stdout.strip(), blobs


def check_blob_hashes(audit: Audit, repo: Path, upstream: Path, manifest: dict):
    kernel_dir = repo / "kernel"
    expected = expected_sources(manifest)
    direct = {r["name"] for r in manifest["sources"] if r["classification"] == "direct"}
    expected_tree = manifest["upstream_kernel_tree"]
    manifest_hashes = {r["name"]: r["upstream_blob_sha1"] for r in manifest["sources"]}
    git = shutil.which("git")
    upstream_commit = manifest["upstream_commit"]
    git_source_blobs = None

    # The local read-only checkout may be older, but the actual locked tree
    # must be verified from either that checkout or the Git object store.
    upstream_tree = git_tree_sha1(upstream) if upstream.is_dir() else None
    if upstream_tree == expected_tree:
        audit.ok("blob.upstream_tree", f"upstream kernel tree == {expected_tree} "
                 f"(upstream_commit={upstream_commit[:12]})")
    else:
        if git:
            for source in (repo, upstream.parent):
                tree, blobs = git_commit_kernel_blobs(source, git, upstream_commit)
                if tree == expected_tree and blobs is not None:
                    git_source_blobs = blobs
                    break
        if git_source_blobs is None:
            audit.fail("blob.upstream_tree", f"no verified upstream tree {expected_tree}; "
                       f"read-only worktree tree: {upstream_tree}")
            return
        audit.ok("blob.upstream_tree", f"upstream kernel tree == {expected_tree} "
                 f"(verified Git object store; worktree tree: {upstream_tree})")

    # Cross-check the repo baseline commit from the manifest if git is available.
    if git:
        baseline_commit = manifest["downstream_baseline_commit"]
        cp = run([git, "-C", str(repo), "rev-parse", f"{baseline_commit}:kernel"])
        if cp.returncode == 0:
            baseline_tree = cp.stdout.strip()
            if baseline_tree == expected_tree:
                audit.ok("blob.repo_baseline_tree", f"repo {baseline_commit[:7]}:kernel == {baseline_tree}")
            else:
                audit.warn(
                    "blob.repo_baseline_tree",
                    f"repo {baseline_commit[:7]}:kernel {baseline_tree} != upstream tree {expected_tree}",
                )
        else:
            audit.skip(
                "blob.repo_baseline_tree",
                f"baseline commit {baseline_commit[:7]} not present in repo history",
            )

    unchanged, modified, missing = [], [], []
    manifest_mismatch = []
    for name in expected:
        repo_file = kernel_dir / name
        up_file = upstream / name
        if not repo_file.exists():
            missing.append(name)
            continue
        # Authoritative upstream blob source: git object store for the locked
        # commit when the local read-only checkout is older, else the matching
        # upstream checkout, finally the manifest per-file hashes.
        source_hash = None
        if git_source_blobs is not None:
            source_hash = git_source_blobs.get(name)
        elif upstream_tree == expected_tree and up_file.exists():
            source_hash = git_blob_sha1(up_file)
        if source_hash is None or manifest_hashes[name] != source_hash:
            manifest_mismatch.append(name)
        expected_hash = manifest_hashes[name]
        if git_blob_sha1(repo_file) == expected_hash:
            unchanged.append(name)
        else:
            modified.append(name)

    if manifest_mismatch:
        audit.fail(
            "blob.manifest_matches_upstream",
            "manifest upstream_blob_sha1 disagrees with upstream checkout: "
            + ", ".join(manifest_mismatch),
        )
    elif manifest_hashes:
        audit.ok("blob.manifest_matches_upstream", "manifest upstream blob hashes agree with upstream tree")

    if missing:
        audit.fail("blob.files_present", "missing files: " + ", ".join(missing))
    else:
        audit.ok("blob.files_present", f"all {len(expected)} .cpp files present in repo/kernel")

    minimum = manifest["policy"]["min_byte_identical_cpp"]
    detail = f"{len(unchanged)}/{len(expected)} .cpp byte-identical to upstream (minimum {minimum})"
    if len(unchanged) >= minimum:
        audit.ok("blob.unchanged_count", detail, unchanged=unchanged, modified=modified)
    else:
        audit.fail("blob.unchanged_count", detail, unchanged=unchanged, modified=modified)

    unexpected_modified = [n for n in modified if n in direct]
    if unexpected_modified:
        audit.fail(
            "blob.direct_unmodified",
            "direct (直) files changed vs upstream: " + ", ".join(unexpected_modified),
        )
    else:
        audit.ok(
            "blob.direct_unmodified",
            f"all {len(direct)} direct files byte-identical to upstream",
        )
    if modified:
        audit.add(
            "INFO",
            "blob.modified_list",
            f"{len(modified)} patched files differ: " + ", ".join(modified),
        )
    else:
        audit.ok("blob.modified_list", "no differences at all")


def parse_nm_defined(path: Path, demangle: bool = True):
    cmd = ["nm"]
    if demangle:
        cmd.append("-C")
    cmd += ["--defined-only", "-g", "--no-sort", str(path)]
    cp = run(cmd)
    if cp.returncode != 0:
        return None, cp.stderr.strip()
    symbols = []
    for line in cp.stdout.splitlines():
        m = re.match(r"^([0-9a-fA-F]*)\s+([A-Za-z?])\s+(.*)$", line)
        if not m:
            continue
        addr, kind, name = m.group(1), m.group(2), m.group(3).strip()
        symbols.append({"addr": addr, "type": kind, "name": name})
    return symbols, ""


def parse_nm_undefined(path: Path):
    cp = run(["nm", "-C", "-u", "--no-sort", str(path)])
    if cp.returncode != 0:
        return None, cp.stderr.strip()
    names = []
    for line in cp.stdout.splitlines():
        m = re.match(r"^\s*[Uwv]\s+(.*)$", line)
        if m:
            names.append(m.group(1).strip())
    return names, ""


def match_symbol(name: str, target: str) -> bool:
    if name == target:
        return True
    if name.startswith(target):
        nxt = name[len(target)]
        if nxt in "(":
            return True
    return False


def check_required_symbols(audit: Audit, label: str, path: Path):
    symbols, err = parse_nm_defined(path)
    if symbols is None:
        audit.fail(f"symbols.{label}", f"nm failed on {path}: {err}")
        return
    strong_ok = {}
    for target in REQUIRED_SYMBOLS:
        hits = [s for s in symbols if match_symbol(s["name"], target)]
        strong = [s for s in hits if s["type"].isupper() and s["type"] in "TDBR"]
        if strong:
            strong_ok[target] = strong[0]
        else:
            weak = [s["name"] for s in hits]
            audit.fail(
                f"symbols.{label}.{target}",
                f"no strong defined symbol in {path} (found: {weak or 'none'})",
            )
    if len(strong_ok) == len(REQUIRED_SYMBOLS):
        audit.ok(
            f"symbols.{label}",
            f"all {len(REQUIRED_SYMBOLS)} required strong symbols defined in {path}",
        )


def check_object_symbols(audit: Audit, repo: Path, build_dir: Path | None,
                         merged_arg: Path | None, exe_arg: Path | None,
                         require_artifacts: bool, stage: str, manifest: dict):
    expected = expected_sources(manifest)
    if build_dir is None and merged_arg is None and exe_arg is None:
        audit.skip("symbols.artifacts", "no --build-dir/--merged-object/--exe supplied")
        return

    individual_objs: list[Path] = []
    if build_dir is not None and build_dir.is_dir():
        individual_objs, _ = find_kernel_objects(build_dir)

    # --- Individual object -> source provenance + provider check ---
    if individual_objs:
        counts = {Path(name).stem: 0 for name in expected}
        unexpected = []
        for obj in individual_objs:
            stem = obj.name.removesuffix(".o").removesuffix(".cpp")
            if stem in counts:
                counts[stem] += 1
            else:
                unexpected.append(obj.name)
        missing = sorted(s for s, n in counts.items() if not n)
        duplicate = sorted(s for s, n in counts.items() if n > 1)
        if unexpected or missing or duplicate:
            audit.fail("objects.individual_count",
                       f"unexpected={unexpected}; missing={missing}; duplicate={duplicate}")
        else:
            audit.ok("objects.individual_count",
                     f"all {len(expected)} manifest kernel objects present exactly once")

        # Strong duplicate detection across individual objects.
        seen: dict[str, list[str]] = {}
        for obj in individual_objs:
            syms, _ = parse_nm_defined(obj)
            if not syms:
                continue
            for s in syms:
                if s["type"].isupper() and s["type"] in "TDBR":
                    seen.setdefault(s["name"], []).append(str(obj))
        dupes = {k: v for k, v in seen.items() if len(set(v)) > 1}
        if dupes:
            sample = "; ".join(f"{k} in {sorted(set(v))}" for k, v in list(dupes.items())[:10])
            audit.fail(
                "objects.no_duplicate_strong",
                f"{len(dupes)} duplicate strong symbols across kernel objects: {sample}",
            )
        else:
            audit.ok("objects.no_duplicate_strong", f"no duplicate strong definitions across {len(individual_objs)} objects")

        # Provider mapping: required symbol must come from its upstream source.
        for target, src in REQUIRED_SYMBOLS.items():
            provider = next(
                (o for o in individual_objs if o.name in (f"{Path(src).stem}.cpp.o", f"{Path(src).stem}.o")),
                None,
            )
            if provider is None:
                audit.fail(f"objects.provider.{target}", f"provider object for {src} not found")
                continue
            syms, _ = parse_nm_defined(provider)
            strong = [
                s for s in (syms or [])
                if match_symbol(s["name"], target) and s["type"].isupper() and s["type"] in "TDBR"
            ]
            if strong:
                audit.ok(
                    f"objects.provider.{target}",
                    f"provided by {provider.name} (from kernel/{src})",
                )
            else:
                audit.fail(
                    f"objects.provider.{target}",
                    f"{target} not strongly defined in {provider.name}",
                )
    elif build_dir is not None and require_artifacts:
        audit.fail(
            "objects.individual_count",
            f"no cider_upstream_kernel_objs object files found under {build_dir}",
        )

    # --- Merged relocatable object ---
    merged: Path | None = merged_arg
    if merged is None and build_dir is not None and build_dir.is_dir():
        candidates = []
        for p in build_dir.rglob("*.o"):
            if not p.is_file() or p.suffix != ".o":
                continue
            if "CMakeFiles" in p.parts:
                continue
            lname = p.name.lower()
            if "merged" in lname or ("upstream" in lname and "kernel" in lname):
                candidates.append(p)
        if candidates:
            candidates.sort(key=lambda p: (not p.name.startswith("cider-upstream-kernel"), len(str(p))))
            merged = candidates[0]

    if merged is None and individual_objs:
        # Independently perform `ld -r` merge of the manifest objects into a temp file.
        ld = shutil.which("ld")
        if ld:
            tmpdir = Path(tempfile.mkdtemp(prefix="cider-k8-merge-"))
            merged_tmp = tmpdir / "cider-upstream-kernel-merged.o"
            cp = run([ld, "-r", "-o", str(merged_tmp)] + [str(o) for o in individual_objs])
            if cp.returncode != 0:
                audit.fail(
                    "objects.merge_ld_r",
                    f"ld -r failed: {cp.stderr.strip()[:500]}",
                )
                shutil.rmtree(tmpdir, ignore_errors=True)
            else:
                audit.ok(
                    "objects.merge_ld_r",
                    f"ld -r merged {len(individual_objs)} objects with no duplicate definitions",
                )
                merged = merged_tmp

    if merged is not None and merged.exists():
        audit.ok("objects.merged_present", str(merged))
        check_required_symbols(audit, "merged", merged)
        # G1 requires recording undefined idroid symbols of the merged object.
        undef_merged, _ = parse_nm_undefined(merged)
        if undef_merged is not None:
            idroid_undef = sorted({n for n in undef_merged if "idroid::" in n})
            audit.add(
                "INFO",
                "merged.undefined_idroid",
                f"{len(idroid_undef)} undefined idroid:: symbols in merged object",
                symbols=idroid_undef,
            )
    elif require_artifacts:
        audit.fail("objects.merged_present", "no merged object available")

    # --- Final ELF executable ---
    exe: Path | None = exe_arg
    if exe is None and build_dir is not None and build_dir.is_dir():
        for wanted in ("cider", "cider-upstream"):
            for p in build_dir.rglob(wanted):
                if p.is_file() and os.access(p, os.X_OK) and p.suffix != ".o":
                    if "CMakeFiles" not in p.parts:
                        exe = p
                        break
            if exe is not None:
                break
    if exe is not None and exe.exists():
        audit.ok("elf.present", str(exe))
        check_required_symbols(audit, "elf", exe)
        undef, _ = parse_nm_undefined(exe)
        if undef is not None:
            idroid_undef = [n for n in undef if "idroid::" in n]
            if idroid_undef:
                audit.fail(
                    "elf.no_unresolved_idroid",
                    f"{len(idroid_undef)} unresolved idroid symbols: "
                    + ", ".join(idroid_undef[:10]),
                )
            else:
                audit.ok("elf.no_unresolved_idroid", "no unresolved idroid symbols")
        # Forbidden old bridge symbols defined in the ELF.
        syms, _ = parse_nm_defined(exe)
        if syms is not None:
            bad = [
                s["name"] for s in syms
                if s["type"].isupper() and s["type"] in "TDBR"
                and any(s["name"].startswith(p) for p in FORBIDDEN_ELF_SYMBOL_PREFIXES)
            ]
            if bad:
                audit.fail(
                    "elf.no_old_bridge_symbols",
                    "old bridge strong symbols in ELF: " + ", ".join(bad[:10]),
                )
            else:
                audit.ok("elf.no_old_bridge_symbols", "no old bridge strong symbols in ELF")
        check_link_inputs(audit, build_dir, exe)
    elif stage == "g2" and require_artifacts:
        audit.fail("elf.present", "cider-upstream executable not found")
    else:
        audit.skip(
            "elf.present",
            "cider-upstream ELF not built yet (G1 only requires manifest objects + ld -r merge; "
            "full ELF/link-graph checks belong to G2)",
        )


def scan_forbidden(text: str, origin: str) -> list[str]:
    hits = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pattern, label in FORBIDDEN_LINK_PATTERNS:
            if pattern.search(stripped):
                hits.append(f"{origin}: {label} :: {stripped[:220]}")
                break
    return hits


def check_link_inputs(audit: Audit, build_dir: Path | None, exe: Path | None):
    hits: list[str] = []
    scanned = []
    roots = []
    if build_dir is not None:
        roots.append(build_dir)
    if exe is not None:
        roots.append(exe.parent)
    for root in roots:
        if not root.is_dir():
            continue
        for p in root.rglob("link.txt"):
            if "cider" in str(p) or "upstream" in str(p):
                scanned.append(str(p))
                hits.extend(scan_forbidden(p.read_text(errors="replace"), str(p)))
        for p in root.rglob("*.map"):
            if p.is_file() and p.stat().st_size < 50_000_000:
                if "cider" in p.name or "upstream" in p.name:
                    scanned.append(str(p))
                    hits.extend(scan_forbidden(p.read_text(errors="replace"), str(p)))
        bn = root / "build.ninja"
        if bn.exists():
            text = bn.read_text(errors="replace")
            # Extract the link rule blocks for cider / cider-upstream.
            blocks = re.findall(
                r"^build\s+[^\n]*(?:cider|cider-upstream)[^\n]*:(?:\s*\n(?:[ \t]+[^\n]*\n)*)",
                text,
                re.MULTILINE,
            )
            if blocks:
                scanned.append(f"{bn} (cider link rules)")
                for b in blocks:
                    hits.extend(scan_forbidden(b, str(bn)))
        # Also inspect build.make for the link command.
        for p in root.rglob("build.make"):
            if "cider.dir" in str(p) or "cider-upstream.dir" in str(p):
                scanned.append(str(p))
                hits.extend(scan_forbidden(p.read_text(errors="replace"), str(p)))
    if hits:
        audit.fail("link.no_old_bridges", "; ".join(hits[:10]))
    elif scanned:
        audit.ok(
            "link.no_old_bridges",
            f"scanned {len(scanned)} link artifact(s); no B5/D3/D4/minimal bridge objects",
        )
    else:
        audit.skip("link.no_old_bridges", "no link artifacts found to scan")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path,
                        default=Path(__file__).resolve().parents[3])
    parser.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--merged-object", type=Path)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--require-artifacts", action="store_true",
                        help="fail if build objects/merged object are missing")
    parser.add_argument("--stage", choices=["g1", "g2"], default="g1",
                        help="g1: manifest objects + hashes + ld -r merge (ELF optional); "
                             "g2: additionally require full cider-upstream ELF + link graph")
    parser.add_argument("--strict", action="store_true",
                        help="treat WARN as failure")
    args = parser.parse_args()

    repo = args.repo.resolve()
    upstream = args.upstream.resolve()
    build_dir = args.build_dir.resolve() if args.build_dir else None

    audit = Audit(strict=args.strict)
    print(f"repo={repo}")
    print(f"upstream={upstream}")
    print(f"build_dir={build_dir}")
    manifest = load_manifest(audit, repo, upstream)
    if manifest is not None:
        print("--- source provenance ---")
        check_sources(audit, repo, build_dir, upstream, manifest)
        print("--- upstream blob identity ---")
        check_blob_hashes(audit, repo, upstream, manifest)
        print("--- symbols and link graph ---")
        check_object_symbols(
            audit, repo, build_dir,
            args.merged_object.resolve() if args.merged_object else None,
            args.exe.resolve() if args.exe else None,
            args.require_artifacts, args.stage, manifest,
        )

    fails = sum(1 for r in audit.results if r["status"] == "FAIL")
    warns = sum(1 for r in audit.results if r["status"] == "WARN")
    print(f"--- summary: {len(audit.results)} checks, {fails} FAIL, {warns} WARN ---")
    if args.json:
        args.json.write_text(json.dumps(audit.results, indent=2, ensure_ascii=False) + "\n")
    return audit.final_status()


if __name__ == "__main__":
    sys.exit(main())
