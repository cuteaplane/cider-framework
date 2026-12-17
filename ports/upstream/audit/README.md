# K8 Independent Audit (`ports/upstream/audit/`)

Owned by K8 (independent acceptance & audit). Does not modify K0–K7 code.

## Scripts

- `audit_g1.py` — automated G1/G2 audit:
  1. **Source provenance** (`sources.*`): parses `compile_commands.json` from a
     configured build dir, confirms every source compiled into
     `cider_upstream_kernel_objs` resolves to `<repo>/kernel/*.cpp` (never a
     copy under `ports/`), covers all 34 plan sources exactly once, and that no
     copies of those `.cpp` files exist under `ports/`.
  2. **Upstream blob identity** (`blob.*`): computes git blob SHA-1 for each
     compiled `.cpp` against the read-only upstream checkout
     (`/home/cuteaplane/.gemini/antigravity/scratch/weishu-idroid-ikernel/iDroid/kernel`),
     asserts ≥ 24 byte-identical `.cpp` and that all 24 "direct" files match.
     Also verifies the upstream `kernel` tree hash equals
     `66f1da8bc4044a54d1fd5ac6b555ded124b8b045`.
  3. **Objects / merged object / ELF symbols** (`objects.*`, `symbols.*`,
     `elf.*`, `link.*`): requires strong (`T`) definitions of
     `idroid::trap::bsd`, `idroid::trap::mach`, `idroid::ipc::mach_msg`,
     `idroid::mig::serve`, `idroid::iokit::serve` in the merged relocatable
     object and final ELF; verifies each comes from its upstream source object;
     runs an independent `ld -r` merge and rejects duplicate strong symbols;
     rejects unresolved `idroid::` references and any B5/D3/D4/minimal or
     `cider_runner_core` objects in link inputs/map/ELF.

- `verify_g1.sh [gcc|clang|both] [--run-tests] [--g2]` — clean out-of-tree
  configure, build of `cider_upstream_kernel_objs` (and `cider-upstream` when
  `--g2` mounts adapters), runs `audit_g1.py --require-artifacts` with
  `--stage g1` or `g2`, optionally full build + `ctest`.

## Usage

```bash
# Static checks only (works before any build exists)
python3 ports/upstream/audit/audit_g1.py

# Full independent G1 verification for GCC 15 and Clang 21
ports/upstream/audit/verify_g1.sh both --run-tests

# G2 full-link + ELF/link-graph audit (mounts adapters)
ports/upstream/audit/verify_g1.sh both --g2 --run-tests
```
