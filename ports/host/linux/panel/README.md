# Cider Framework Phase 2 task E: Linux panel client

This directory owns the Linux side of the panel link described in
[`kernel/hostlink.h`](../../../../kernel/hostlink.h) lines 11-63:

- `hostlink_protocol.{h,cpp}` - one streaming decoder and input encoder shared
  by the headless verifier and the Wayland client.
- `panel_test.cpp` - the independent `panel` verifier (no window, no guest).
- `panel_e2e_test.cpp` - cross-process Unix-socket end-to-end test
  (`panel_e2e_test`): a forked producer serves split/slow frames and parses
  panel input while the client verifies BGRX->RGBA->XRGB conversion, corners,
  sequence reset on reconnect, random-colour redraw readback, focus-loss
  releases and clean exit with no zombie or residual socket.
- `wayland_panel.cpp` - `cider-panel-wayland`, an `xdg-shell` + `wl_shm`
  window client.
- `CMakeLists.txt`, `transform_wayland_protocol.cmake` - standalone/component
  build glue.  The transform only fixes wayland-scanner's C interface tables
  so they export external-linkage symbols when compiled as C++ (the parent
  `ports` project enables CXX, not C).

Nothing outside `ports/host/linux/panel/` is modified.  CMake integration is
the integrator's job (see below).

## What is implemented

### Wire decoder (`IDFB`, `IDPW`, `IDSR`)

- `IDFB`: 16-byte little-endian header (`magic`, `width`, `height`, `sequence`)
  followed by exactly `width * height * 4` RGBA bytes.  Headers and payloads
  may be split at any byte boundary; the decoder consumes the declared payload
  length even when those bytes look like `IDPW`/`IDSR`/`IDFB`.
- Rejects zero width/height, 32-bit multiplication overflow, and dimensions
  over `FrameLimits` (default `4096 x 2160`).  A failed decoder returns
  `kAlreadyFailed` until `reset()`, so a malformed stream cannot silently
  resynchronise.
- `IDPW`/`IDSR` are read as complete 16-byte control records before the next
  header is parsed.  The decoder exposes `on_power`/`on_sensor_rate`.
- `reset()` is the disconnect path: it drops a partial header or payload and
  clears the remembered sequence, so a reconnected server may start at zero.
- `IDCU` is never sent and `IDCB`/`IDCP` are reported as unsupported; a
  conforming Phase 2 server does not send cursor packets without the opt-in.

### Input encoder (`IDKY`, `IDPT`, `IDCR`)

Every record is exactly 20 little-endian bytes:

| Record | Words |
|---|---|
| `IDKY` | magic, HID usage page, usage, down (0/1), 0 |
| `IDPT` | magic, buttons (`1` left, `2` right, `4` middle), flags (bit 0 = absolute 0..1), f32 x, f32 y |
| `IDCR` | magic, f32 dy, f32 dx, 0, 0 |

- Linux evdev key codes map to USB HID keyboard page `0x07` or consumer page
  `0x0C`; modifiers (`KEY_LEFTCTRL`...`KEY_RIGHTMETA` -> usages `0xE0`...`0xE7`)
  are included.
- An XKB keymap/state (default `evdev/pc105/us`, replaced by the compositor's
  keymap) tracks effective modifiers.  `InputEncoder::modifier_active()` and
  `xkb_effective_mods()` expose the result.
- Repeated presses are de-duped and stray releases are ignored.
- Pointer motion is mapped from client-area pixels to panel `[0, 1]` by
  removing the aspect-preserving letterbox bars; points in the bars clamp to
  the adjacent edge.
- Wayland axis values are positive down/right; `IDCR` uses positive `dy` up
  and positive `dx` left, so both axes are inverted.  One wheel detent
  (`10.0` in Wayland `wl_fixed` units) becomes one unit.  Horizontal and
  vertical axes are separate, explicitly tested paths.
- `set_focus(false)` releases every held key in reverse press order and sends
  one absolute `IDPT` with `buttons = 0`; subsequent key/motion/button/axis
  events are dropped until focus returns.  This is the anti-sticky-key guard.

### Phase 3 reservation

`FrameDescriptor` already carries width, height, stride, format, sequence,
`timestamp_ns`, pixel pointer, release callback + user data/token, and an
optional `DmaBufExtension` (four planes with fd/offset/stride/modifier,
acquire and release fence fds).  Phase 2 produces only `FrameFormat::kRgba8888`
CPU pixels.

### Wayland client

`cider-panel-wayland`:

- binds `wl_compositor`, `wl_shm`, `xdg_wm_base` and `wl_seat`;
  creates an `xdg-shell` toplevel and commits its first buffer only after the
  first `xdg_surface.configure`;
- allocates 2-3 `wl_shm` slots with `WL_SHM_FORMAT_XRGB8888` (the memory bytes
  are `B,G,R,X`; X is written as `0xFF`), honours `wl_buffer.release`, paces
  with `wl_surface.frame`, and when every slot is busy only overwrites the
  latest complete frame (`latest_`), never queues a backlog;
- scales the panel image into the client area preserving aspect ratio with
  black bars (nearest-neighbour), and maps pointer motion back through the
  same content rectangle;
- forwards keyboard/pointer events only while its keyboard focus is on this
  surface; `wl_keyboard.leave` releases held keys/buttons;
- connects to the panel Unix stream socket with bounded retries
  (`--connect-retries`, default 600 at `--retry-delay-ms` 100) and reconnects
  with `FrameDecoder::reset()` on EOF/error;
- exits `77` with a `77 BLOCKED:` diagnostic when no Wayland compositor or
  panel socket is available.

## Build and test (repository-external)

GCC 15:

```bash
cmake -S ports/host/linux/panel -B /tmp/cider-p2e-build-gcc \
      -DCMAKE_CXX_COMPILER=g++-15 -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/cider-p2e-build-gcc -j4
ctest --test-dir /tmp/cider-p2e-build-gcc --output-on-failure
```

Clang 21:

```bash
cmake -S ports/host/linux/panel -B /tmp/cider-p2e-build-clang \
      -DCMAKE_CXX_COMPILER=clang++-21 -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/cider-p2e-build-clang -j4
ctest --test-dir /tmp/cider-p2e-build-clang --output-on-failure
```

The `panel` test is the headless verifier.  It performs 14 cases / 238 checks:
2x2 colour block byte comparison, row-padded stride conversion, every-byte
segmented reads with interleaved `IDPW`/`IDSR`, payload bytes that imitate
control magic, zero/overflow/over-limit dimensions, reconnect sequence reset
and partial-frame discard, letterbox scaling, frame descriptor release and
DMA-BUF slot validation, evdev->HID mapping, key dedupe, XKB modifier
tracking, focus-loss key/button release, pointer mapping/buttons, and both
wheel directions.

The `panel_e2e_test` executable is the cross-process end-to-end test (187
checks): forked producer over a session Unix socket, bounded connect retries,
1440x900 and 1280x720 BGRX->RGBA(alpha=255)->XRGB8888 validation, four corner
blocks and sequences, 2x2 and padded strides, split reads/writes, slow-client
latest-complete-frame backpressure, IDKY/IDPT/IDCR redraw readback, reconnect
sequence reset, focus-loss releases, and clean process/socket/pipe cleanup.

The Wayland window test requires an isolated compositor (Weston or another
headless compositor) plus a panel Unix socket.  On this host no Weston was
found, so the live window test is reported as `77 BLOCKED`; the client itself
does return exactly that code when `WAYLAND_DISPLAY` is unavailable.

## CMake integration

In [`ports/CMakeLists.txt`](../../../CMakeLists.txt), add one entry to
`CIDER_VERIFIED_COMPONENT_DIRS`:

```cmake
set(CIDER_VERIFIED_COMPONENT_DIRS
  host/linux/vm
  host/linux/panel
  arch/x86_64/image
  # ...
)
```

The existing `cider_add_optional_subdirectory("${component_dir}")` will then
mount this component.  It defines:

- library `cider_panel_protocol` (public include dir `ports/host/linux/panel`,
  links `PkgConfig::XKBCOMMON`);
- executable `panel` and CTest test `panel`;
- executable `cider-panel-wayland` (requires `wayland-client`,
  `wayland-protocols`, `wayland-scanner`, `xkbcommon`).

`CIDER_PANEL_BUILD_WAYLAND=OFF` skips the window target if the host lacks the
Wayland development files.  The component does not touch the default `cider`
target and does not change the upstream kernel build.

## Runtime invocation

```bash
# In a Wayland session with the guest panel socket:
./cider-panel-wayland --socket "$XDG_RUNTIME_DIR/cider/<session>/sockets/panel.sock"

# With a headless Weston, for example:
weston --backend=headless-backend.so --socket=wayland-panel &
WAYLAND_DISPLAY=wayland-panel ./cider-panel-wayland --socket /path/to/panel.sock
```
