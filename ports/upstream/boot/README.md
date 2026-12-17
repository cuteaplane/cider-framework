# Cider Framework · `ports/upstream/boot/`

K0-owned host entry for the upstream-kernel production executable
`cider-upstream`.

- `main.cpp` — thin `main()` that calls the shared pure-host CLI front-end
  (`cider_runner_cli`: banner, argument parsing, `--root` validation).
- `boot.h` / `upstream_boot.cpp` — K0 boot-sequence entry. The skeleton prints
  a clear not-yet-linked diagnostic; K0 replaces it with the upstream
  initialization order (see section 3.4 of
  `upstream_kernel_reuse_plan.md`) once K1–K7 adapters are available.
- `cider-upstream` links `$<TARGET_OBJECTS:cider_upstream_kernel_objs>`,
  `cider_kernel_adapters` (optional K1–K7 adapter targets), `cider_runner_cli`
  and `Threads::Threads`, and emits `cider-upstream.map` in the build dir.
  It never links `cider_runner_core`, B5, D3, D4 or `minimal`.
