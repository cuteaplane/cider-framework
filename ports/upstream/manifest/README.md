# Cider Framework · `ports/upstream/manifest/`

K0-owned provenance lock for the direct compilation of upstream `kernel/*.cpp`.

## Files

- `upstream_manifest.json` — machine-readable lock:
  - `upstream_commit` (`1d3faa5824a24e01d8e4f6dd60ac62a5e602fa2a`), subject and
    `upstream_kernel_tree` (`7284baf79023148f15a4909f5f27581f08220845`);
  - the 45 compiled units (`29 direct + 16 patched`) with upstream git blob
    SHA-1, owner (K0–K7), patch rationale and verification focus;
  - the 12 excluded/replaced upstream units and their replacement rationale;
  - policy flags (`compile_in_place`, `no_ports_copies`, minimum 29
    byte-identical `.cpp` files, direct files unchanged).
- `generate_manifest.py` — deterministic generator/checker that reads the
  upstream commit from the read-only upstream repository when present, or from
  the downstream repo git object store (the synced upstream history) when the
  read-only checkout is an older baseline; blob hashes are never hand-written.

## Regenerate / verify

```bash
python3 ports/upstream/manifest/generate_manifest.py
python3 ports/upstream/manifest/generate_manifest.py --check
```

`ports/upstream/CMakeLists.txt` reads this manifest at configure time, checks
that `CIDER_KERNEL_SOURCES` matches the 45 manifest entries, and writes
`cider-upstream-sources.json` + `cider-upstream-sources.txt` into the build
directory with actual downstream SHA-1 hashes and the current byte-identical
count.
