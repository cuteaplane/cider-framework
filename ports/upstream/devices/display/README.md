# `ports/upstream/devices/display` — Intel display (IOFramebuffer / AppleGPUWrangler) + `surface` test

Phase 2 task D (P2-2), the display/input half. **Nothing here modifies `kernel/`.**
The module reuses the real upstream sources (`kernel/iosurface.cpp`,
`kernel/hostlink.cpp`, `kernel/iokit.cpp`, `kernel/ipc.cpp`, …) the production
`cider` runner links, and adds:

| File | Role |
|---|---|
| `intel_display.h` / `intel_display.cpp` | Portable Intel `IOFramebuffer` and `AppleGPUWrangler` prototype: the external-method byte tables, VRAM/cursor bookkeeping, EDID, and BGRX scanout. No kernel dependency; unit-testable on its own. |
| `intel_fb_test.cpp` | Byte-by-byte test table for the prototype (see below). |
| `surface_display_test.cpp` | End-to-end `surface` test against the real kernel objects: IOSurface lifecycle, cross-process attachments, Mach-port passing, the 2817/2871 connection probe, colour-block frames through hostlink, and HID key/pointer injection through `IOHIDEventService`. |
| `intel_devices.json` | Minimal Intel guest device descriptions (IOHIDSystem, keyboard/pointer `IOHIDEventService`, `AppleGPUWrangler`, `IONDRVFramebuffer`, `AppleDisplay`, …) for task B's `IntelDeviceEntry` / `devices.json`. |
| `CMakeLists.txt` | Build fragment: `cider_display_devices` (always) + the two tests (standalone only). |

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
4. **HID key/pointer injection** — a synthetic registry (`IOHIDEventService` keyboard
   0x01/0x06, pointer 0x01/0x02, `IOHIDSystem`), open the keyboard (`esuc`), map its
   event queue (2863), set the notification port (2818), then feed `IDKY` records through
   the real panel link: the queue carries `a` down then `a` up **in order**, and closing
   the link (disconnect) releases a still-held key with an **up** event.

## `intel_fb_test.cpp` byte tables

The minimum external-method set the Intel WindowServer calls. Wrong-length output
buffers are `kIOReturnBadArgument`; unverified selectors (incl. 17/18) are
`kIOReturnUnsupported`, never a blanket success.

| Request | Asserted output |
|---|---|
| FB 0 (`create_shared_cursor`) | `StdFBShmem_t` header: bounds `{0,w,0,h}` at +48, version at +56, struct size at +60; `236 + w·h·4·33` rounded to 4 KiB; repeated-larger → `NoMemory`. |
| FB 1 (pixel info) | `IOPixelInformation` ≥172 bytes: row bytes `w·4`@0, 32 bpp@8, RGB masks 0x00ff0000/0x0000ff00/0x000000ff, `--------RRRRRRRRGGGGGGGGBBBBBBBB`@88, w@156 h@160. |
| FB 2/5/6/7/8 | mode 1/depth 0; `IODisplayModeInformation` 1440×900, `60<<16`@8, flags 7@16; one mode; mode id 1; aperture offset 0. |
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

Measured (this tree): **both compilers pass 2/2** — `intel_fb_test` 93 checks,
`surface_display_test` 59 checks (`all N checks passed`). `intel_fb_test` also
runs directly with one `clang++`/`g++` invocation.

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
- The guest probe (`tests/guest/cider-display/display_hid_probe.c`) targets the
  macOS SDK and is not built on Linux; see its README for the SDK build and the
  Linux structural `syntax_check.sh`.
- `intel_devices.json` is a description for task B; B serializes it into the
  session's registry/job manifests.
