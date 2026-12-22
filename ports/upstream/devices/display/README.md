# `ports/upstream/devices/display` — Intel display (IOFramebuffer / AppleGPUWrangler) + `surface` test

Phase 2 task D (P2-2), the display/input half. **Nothing here modifies `kernel/`.**
The module reuses the real upstream sources (`kernel/iosurface.cpp`,
`kernel/hostlink.cpp`, `kernel/iokit.cpp`, `kernel/ipc.cpp`, …) the production
`cider` runner links, and adds:

| File | Role |
|---|---|
| `intel_display.h` / `intel_display.cpp` | Portable Intel `IOFramebuffer` and `AppleGPUWrangler` prototype: the external-method byte tables, VRAM/cursor bookkeeping, geometry/refresh-aware EDID, and BGRX scanout. No kernel dependency; unit-testable on its own. |
| `display_kernel_adapter.h` / `.cpp` | Kernel glue (`idroid::mig::cider_display_mig_{enabled,serve,shutdown}`): the managed-guest-VM `FbMemory` allocator (`vm::map_anon`/`vm::deallocate`), the narrow pre-dispatch that validates a live `IONDRVFramebuffer`/`AppleGPUWrangler` connection through the original `iokit::serve` 2817/2800/2801/2871 calls, the hostlink scanout wiring, and idempotent teardown. Only this target includes `kernel/*.h`. |
| `intel_fb_test.cpp` | Byte-by-byte test table for the prototype (see below). |
| `surface_display_test.cpp` | End-to-end `surface` test against the real kernel objects: IOSurface lifecycle, cross-process attachments, Mach-port passing, the 2817/2871 connection probe, colour-block frames through hostlink, HID key/pointer injection through `IOHIDEventService`, and the Intel display path through the real `mig::serve` at 2880×1800@60, 3072×1920@60 and 1440×900@60 (open, modes, wrangler card table, cursor/VBL, VRAM map, hostlink frame, live AGDC EDID, 10,000-call port re-check). |
| `intel_devices.json` | Minimal Intel guest device descriptions (IOHIDSystem, keyboard/pointer `IOHIDEventService`, `AppleGPUWrangler`, `IONDRVFramebuffer`, `AppleDisplay`, …) for task B's `IntelDeviceEntry` / `devices.json`. |
| `CMakeLists.txt` | Build fragment: `cider_display_devices` (portable) + `cider_display_kernel_adapter` (kernel glue, registered in `CIDER_KERNEL_ADAPTER_TARGETS`) always, and the two tests (standalone only). |


## The `surface` test (`surface_display_test.cpp`)

Drives the real upstream kernel objects exactly as `ports/upstream/tests/g3_services_test.cpp`
does (`idroid::shm/ipc/proc/fileport/memobj/iosurface/iokit/kevent` init, then
`$<TARGET_OBJECTS:cider_upstream_kernel_objs>` + `cider_kernel_adapters`).

1. **IOSurface lifecycle** — create (selector 0), hold/layout read-back, set/get/remove
   value (9/10/11) with hand-written OSSerializeBinary, a **fork**ed child that sees
   the parent's `ParentKey`, writes `ChildKey` and removes `ParentKey` (surfaceport.c's
   behaviour on the shared arena), Mach-port passing (`IOSurfaceCreateMachPort` 35 →
   `IOSurfaceLookupFromMachPort` 34 → `port_deallocate`), and trap 5 releasing the last
   reference (the surface is gone).
2. **2817/2871 non-recursive connection probe** — open a native `kIoConnect` on the Root
   node (2862), then loop **10,000×**: 2817 `io_connect_get_service` → the service's
   `kIoObject` send right → `ipc::kobject_of` verifies the type/registry node → 2871
   `io_registry_entry_get_registry_entry_id` → release the temporary right. The task's
   port count is checked unchanged before/after (no leak).
3. **Colour-block frames through hostlink** — an 8×4 BGRA surface whose 64-byte rows
   carry 32 bytes of visible pixels and 32 bytes of `0x7E` stride padding; four corner
   colours; a real panel Unix socket; byte-for-byte corner checks (BGRA→RGBA), the
   padding marker never reaches the frame, and unchanged pictures are de-duplicated while
   a changed pixel is re-sent.
4. **HID key/pointer injection** — a synthetic registry using the modern built-in
   `IOHIDEventDriver` layout from fwprep (`Built-In=true`, conforming to
   `IOHIDEventService`: keyboard 0x01/0x06, trackpad pointer 0x01/0x02, plus
   `IOHIDSystem`), open the keyboard (`esuc`), map its event queue (2863), set the
   notification port (2818), then feed `IDKY` records through the real panel link: the
   queue carries `a` down then `a` up **in order**, and closing the link (disconnect)
   releases a still-held key with an **up** event.

### M1: Intel display end-to-end through the real `mig::serve` (`display_kernel_adapter`)

`test_display_mig` drives the *actual* `idroid::mig::serve` entry point (same `Request`/
`ReplySpec` path `ipc::mach_msg` uses), with a synthetic registry carrying
`IOPCIDevice → IONDRVFramebuffer (IOFramebuffer)`, `AppleGPUWrangler` and
`RgfxDeviceControl (AppleGraphicsDeviceControl)`. It runs once per panel mode
2880×1800@60, 3072×1920@60 and the legacy 1440×900@60:

- open `IONDRVFramebuffer` / `AppleGPUWrangler` (2862) → `kIoConnect`; query mode 2/5/6/7/8
  and pixel info 1 (FB 5 / FB 1 match the configured width, height, `60<<16` refresh and
  `width*4` row bytes); read the `0x23bc`-byte wrangler card table (0xa0000002) through
  the **OOL** output descriptor, and check the record carries the real PCI/fb Registry
  IDs (0x400/0x500), not port names;
- cursor create (FB 0), `2863` cursor map before create fails `NoMemory`, then succeeds;
  `2863` maps VRAM (type 110 / alias 0) at a **managed guest address** of exactly the
  mode's 4 KiB-aligned BGRX size (20,738,048 / 23,592,960 / 5,185,536 bytes); a non-task
  port in the owning-task slot is refused; malformed 2865 inband lengths return
  `BadArgument` instead of wrapping;
- the live `StdFBShmem_t` VBL clock advances at 60 Hz (`vblDelta == kFrequency / 60`);
  the production AGDC `0x986` EDID matches the geometry and 60 Hz pixel clock
  (36,797 / 41,456 / 10,650 in 10 kHz units);
- draw four BGRX corner blocks into the mapped VRAM, `hostlink::changed()`, and read the
  `IDFB` frame back over a real panel socket (BGRX→RGBA with alpha 255), then verify the
  paced watcher pushes a changed frame without a manual `changed()`;
- **10,000** FB 8 calls through `mig::serve` leave the task's port count unchanged (the
  adapter's temporary 2817 service right and registry probes release on every path);
- `cider_display_mig_shutdown()` stops scanout, revokes the callback and releases the
  managed mappings; a second call is a no-op (no double free / dangling scanout).

`CIDER_DISPLAY_MIG=0` disables the pre-dispatch entirely, restoring the pre-existing
2800–2899 `iokit::serve` path verbatim.

## `intel_fb_test.cpp` byte tables

The minimum external-method set the Intel WindowServer calls. Wrong-length output
buffers are `kIOReturnBadArgument`; unverified selectors (e.g. 17) and unknown
attributes of 18/19 are `kIOReturnUnsupported`, never a blanket success.

| Request | Asserted output |
|---|---|
| FB 0 (`create_shared_cursor`) | `StdFBShmem_t` header: bounds `{0,w,0,h}` at +48, version at +56, struct size at +60; `236 + w·h·4·33` rounded to 4 KiB; repeated-larger → `NoMemory`. |
| FB 1 (pixel info) | `IOPixelInformation` ≥172 bytes: row bytes `w·4`@0, 32 bpp@8, RGB masks 0x00ff0000/0x0000ff00/0x000000ff, `--------RRRRRRRRGGGGGGGGBBBBBBBB`@88, w@156 h@160. |
| FB 2/5/6/7/8 | mode 1/depth 0; `IODisplayModeInformation` for the configured panel geometry (1440×900, 2880×1800 or 3072×1920), `60<<16`@8, flags 7@16; one mode; mode id 1; aperture offset 0. |
| FB 9 (`extSetBounds`) | 使用首个 `IOGBounds` 更新共享光标头的物理边界（+48），并按原点差值平移保存区域（+12）。第二个矩形作为虚拟边界，缺省时沿用物理边界。允许空矩形，拒绝不足 8 字节的输入、标量及输出请求。 |
| 2863 map | type 100 → cursor, 110 or 0 → VRAM (4 KiB); cursor-before-create → `NoMemory`; other → `Unsupported`. |
| AppleGPUWrangler `0xa0000001/2/4` | version echo; `0x23bc`-byte card table (count@0, record@60: flags `0x10`@+4, PCI registry id@+16, fb count@+24, fb registry id@+32 — registry IDs, not port names); wait succeeds when published, `Timeout` otherwise. |

## Build & test (out-of-tree, GCC 15 + Clang 21)

```bash
# Clang 21
cmake -S ports/upstream/devices/display -B /tmp/cider-p2d-build -G Ninja \
      -DCMAKE_CXX_COMPILER=clang++-21 -DCMAKE_C_COMPILER=clang-21
cmake --build /tmp/cider-p2d-build && ctest --test-dir /tmp/cider-p2d-build --output-on-failure

# GCC 15
cmake -S ports/upstream/devices/display -B /tmp/cider-p2d-build-gcc -G Ninja \
      -DCMAKE_CXX_COMPILER=g++-15 -DCMAKE_C_COMPILER=gcc-15
cmake --build /tmp/cider-p2d-build-gcc && ctest --test-dir /tmp/cider-p2d-build-gcc --output-on-failure
```

`intel_fb_test` also runs directly with one `clang++`/`g++` invocation.

## CMake integration (for `integrator-2`)

No parent file was edited (the module never touches `ports/CMakeLists.txt` or
`ports/upstream/CMakeLists.txt`). To wire it in:

1. **Portable prototype into the main build** — either
   - add `add_subdirectory(display)` to `ports/upstream/devices/CMakeLists.txt`
     (the `display/CMakeLists.txt` sees `CIDER_UPSTREAM_MOUNTED` and only defines
     `cider_display_devices`, then appends it to `CIDER_KERNEL_ADAPTER_TARGETS`), or
   - add `ports/upstream/devices/display` to the adapter set directly.
   `cider_display_devices` is a small static lib of pure ABI code with no kernel
   dependency, so linking it into `cider` is safe and adds no behavior until the
   kernel pre-dispatch below calls it.
2. **Kernel glue (not this task's file)** — where a device probe confirms the
   original 2800–2899 path is insufficient, the kernel integrator adds *one*
   conditional pre-dispatch in `kernel/mig.cpp` that routes
   `conforms(node,"IOFramebuffer")` and `cls=="AppleGPUWrangler"` external methods
   to `cider::devices::display::fb_method` / `gpu_wrangler_method`. Unmatched
   requests fall through to `iokit::serve` unchanged. Until then, `cider` builds
   and behaves exactly as now.
3. **Tests** — `surface_display_test` is standalone-only (it needs the full
   kernel object set); the audit driver (`ports/upstream/audit/phase2/check`)
   can invoke it from `/tmp/cider-p2d-build` as the `surface` case binary. If the
   audit binary name differs, point the `surface` case glob at
   `surface_display_test`.

## Scope / limits

- Phase 2 provides CPU pixels only; no DMA-BUF/Metal (Phase 3). The prototype is
  the byte-accurate ABI + bookkeeping, not a hardware driver.
- The adapter selects one fixed panel geometry per run (`--panel WxH` /
  `iokit::g_panel_width,height` and `hostlink::g_refresh_hz`); switching modes requires
  `cider_display_mig_shutdown()` before the next VRAM allocation. The standalone EDID
  helper encodes one 128-byte detailed timing and rejects active dimensions above 4095
  or pixel clocks above 655.35 MHz instead of wrapping; the production AGDC EDID lives in
  `kernel/iokit.cpp` (not edited here).
- The scanout watcher updates VBL timestamps at the target refresh rate and aligns its
  change-detection scans to the VBL grid, so idle backoff (60→30→15→10→5 Hz) no longer
  slows the `StdFBShmem_t` VBL clock or lets the 3K full-frame hash consume the active
  60 Hz slot.
- The guest probe (`tests/guest/cider-display/display_hid_probe.c`) targets the
  macOS SDK and is not built on Linux; see its README for the SDK build and the
  Linux structural `syntax_check.sh`.
- `intel_devices.json` is a description for task B; B serializes it into the
  session's registry/job manifests.
