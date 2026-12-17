# Cider Framework · `ports/upstream/boot/`

K0-owned host entry for the default upstream-kernel production executable
`cider` (emitted at `build/.../upstream/cider`). The compatibility custom
target `cider-upstream` is retained for existing G1/G2 audit scripts.

- `main.cpp` — thin `main()` that calls the shared pure-host CLI front-end
  (`cider_runner_cli`: banner, argument parsing, `--root` validation).
- `boot.h` / `upstream_boot.cpp` — upstream initialization sequence following
  section 3.4 of `upstream_kernel_reuse_plan.md`:
  1. fd limit + kernel log;
  2. independent writable root view beside the source image (directories +
     hardlinked files + fresh `/System/Library/Caches/idroid/identity`
     populated from the guest's `SystemVersion.plist`), with
     `path::set_shm_parent` / `path::set_root` pointing at that view;
  3. `identity::mac()`, `darwin::g_macos_ssv`, `loader::g_platform = 1` and
     `g_exe_path` kept consistent;
  4. `cpu_topo::init`, `shm::init`, `trap::init_status_lock`,
     `trap::init_ino_cache`, panel power, battery/sensors/wifi, `iokit::init`,
     `torch::init`;
  5. `ipc::init(100)`, `proc::init_first(100)`, `fileport::init`,
     `memobj::init`, `iosurface::init`, `iokit::init_input`;
  6. `vm::reserve_all`, `commpage::install`, `install_signal_handlers`,
     `install_seccomp`, main-thread guest TSD `%gs` page bind and A2 SUD
     `prepare_thread` with an upstream `idroid::trap::dispatch` handler;
  7. `proc::exec_image` (disk dyld + shared cache + KernelArgs stack);
     K2 `enter_process` flips the SUD selector to BLOCK immediately around
     A1 `enter_guest` and restores ALLOW on return.
- `cider` links `$<TARGET_OBJECTS:cider_upstream_kernel_objs>`,
  `cider_kernel_adapters` (K1–K7 adapter targets, mounted by default via
  `CIDER_UPSTREAM_MOUNT_ADAPTERS=ON`), `cider_runner_cli` and
  `Threads::Threads`, and emits `cider.map` in the build dir. It never links
  `cider_runner_core`, B5, D3, D4 or `minimal`; the legacy self-bridge runner
  is only built as `cider-legacy` with `-DCIDER_BUILD_LEGACY_BRIDGE=ON`.

The source guest root is never written to: the view is a sibling directory
named `.<root-basename>.cider-view` containing a `root/` mirror and the shared
memory parent. K3/K5/K6 provide `vm::reserve_all`, `loader::g_platform`,
`g_exe_path` and `threads::qos_nice_init` at G2.
