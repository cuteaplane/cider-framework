# Cider Framework · `ports/upstream/manifest/`

K0-owned provenance lock for the direct compilation of upstream `kernel/*.cpp`.

## Files

- `upstream_manifest.json` — machine-readable lock:
  - `upstream_commit` (`b8ea48182cfe902732d334400d9440bcad430fc5`), subject and
    `upstream_kernel_tree` (`66f1da8bc4044a54d1fd5ac6b555ded124b8b045`);
  - the 34 compiled units (`24 direct + 10 patched`) with upstream git blob
    SHA-1, owner (K0–K7), patch rationale and verification focus;
  - the 12 excluded/replaced upstream units and their replacement rationale;
  - policy flags (`compile_in_place`, `no_ports_copies`, minimum 24
    byte-identical `.cpp` files, direct files unchanged).
- `generate_manifest.py` — deterministic generator/checker that reads the
  read-only upstream repository (`git ls-tree`/`rev-parse`) so blob hashes are
  never hand-written.

## Regenerate / verify

```bash
python3 ports/upstream/manifest/generate_manifest.py
python3 ports/upstream/manifest/generate_manifest.py --check
```

`ports/upstream/CMakeLists.txt` reads this manifest at configure time, checks
that `CIDER_KERNEL_SOURCES` matches the 34 manifest entries, and writes
`cider-upstream-sources.json` + `cider-upstream-sources.txt` into the build
directory with actual downstream SHA-1 hashes and the current byte-identical
count.
