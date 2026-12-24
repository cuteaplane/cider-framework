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
| `IDPT` | magic, buttons (`1` left, `2` right, `4` middle, `8` back, `16` forward), flags (bit 0 = absolute 0..1), f32 x, f32 y |
| `IDCR` | magic, f32 dy, f32 dx, 0, 0 |

- Linux evdev key codes map to USB HID keyboard page `0x07` or consumer page
  `0x0C`; modifiers (`KEY_LEFTCTRL`...`KEY_RIGHTMETA` -> usages `0xE0`...`0xE7`)
  are included, as are the ISO/JIS extra keys (`KEY_102ND` -> `0x64`,
  international/LANG usages) that ISO pc105 hardware reports.  Mouse thumb
  buttons `BTN_SIDE`/`BTN_EXTRA` (and `BTN_BACK`/`BTN_FORWARD`) map to the
  wire protocol's existing back/forward bits `8`/`16`.
- An XKB keymap/state (default `evdev/pc105/us`, replaced by the compositor's
  keymap) tracks effective modifiers.  `InputEncoder::modifier_active()` and
  `xkb_effective_mods()` expose the result.
- Repeated presses are de-duped and stray releases are ignored.  Wayland's
  own repeat events (or a future `repeated` key state) stay de-duped because
  the guest's HID stack performs key repeat.
- The last pointer position is stored in surface-local coordinates and mapped
  on demand through the current panel/surface letterbox rectangle.  This keeps
  3K/HiDPI scaling exact: a window resize, panel resolution change, or the
  first frame arriving after `wl_pointer.enter` recomputes the click position
  instead of using a stale normalized coordinate or invented centre.  Points
  in the black bars clamp to the adjacent edge.
- Wayland axis values are positive down/right; `IDCR` uses positive `dy` up
  and positive `dx` left.  Scroll events are accumulated per `wl_pointer.frame`:
  `axis_value120` (v8+) wins over the continuous value when present,
  `axis_discrete` (v5-7) is a zero-continuous fallback, and diagonal gestures
  become one combined `IDCR` record.  On seat version 9+,
  `axis_relative_direction` removes any host natural-scrolling inversion so
  the guest's own natural-scrolling setting applies (matching the direct GPU
  window path).  One wheel detent (`10.0` in Wayland `wl_fixed` units, or 120
  in `axis_value120`) becomes one unit.
- `set_focus(false)` releases every held key in reverse press order and sends
  one absolute `IDPT` with `buttons = 0`; subsequent key/motion/button/axis
  events are dropped until focus returns.  `wl_pointer.leave`, pointer
  capability removal and seat removal release held buttons (Wayland does not
  deliver the release to a surface that lost pointer focus).  A panel socket
  disconnect clears the encoder's held-state mirror without emitting, matching
  the guest hostlink's release-on-EOF, so reconnecting cannot inject a stale
  button press or miss the next key press.

### Phase 3 reservation

`FrameDescriptor` already carries width, height, stride, format, sequence,
`timestamp_ns`, pixel pointer, release callback + user data/token, and an
optional `DmaBufExtension` (four planes with fd/offset/stride/modifier,
acquire and release fence fds).  Phase 2 produces only `FrameFormat::kRgba8888`
CPU pixels.

### Wayland client

`cider-panel-wayland`:

- binds `wl_compositor`, `wl_shm`, `xdg_wm_base`, `wl_output` and `wl_seat` (seat version
  capped at 9: gains pointer `axis_relative_direction` without the unrelated
  v10 keyboard repeated state); creates an `xdg-shell` toplevel and commits
  its first buffer only after the first `xdg_surface.configure`;
- honours the output scale (`wl_output.scale`): a HiDPI output (scale 2) gets
  `wl_shm` buffers of `client_width * scale` by `client_height * scale`, attached
  with `wl_surface.set_buffer_scale`, with buffer-pixel damage; a 2880x1800 panel
  backing is therefore shown pixel-for-pixel instead of being upscaled;
- allocates 2-3 `wl_shm` slots with `WL_SHM_FORMAT_XRGB8888` (the memory bytes
  are `B,G,R,X`; X is written as `0xFF`), honours `wl_buffer.release`, paces
  with `wl_surface.frame`, and when every slot is busy only overwrites the
  latest complete frame (`latest_`), never queues a backlog;
- scales the panel image into the client area preserving aspect ratio with
  black bars (nearest-neighbour), and maps pointer motion back through the
  same content rectangle;
- forwards keyboard/pointer events only while its keyboard focus is on this
  surface; `wl_keyboard.leave` releases held keys/buttons, and pointer/seat
  loss releases buttons;
- connects to the panel Unix stream socket with bounded retries
  (`--connect-retries`, default 600 at `--retry-delay-ms` 100) and reconnects
  with `FrameDecoder::reset()` on EOF/error;
- exits `77` with a `77 BLOCKED:` diagnostic when no Wayland compositor or
  panel socket is available.

Under socket backpressure `InputWriteQueue` replaces the tail unsent absolute
`IDPT` record with the newest position once a pointer run is established, so a
high-rate (e.g. 1000 Hz) mouse does not fill the 1024-record queue during a
peer stall and force a reconnect.  Button transitions, keys, wheels and the
newest position of each pointer run stay explicit and in order.

This client is the CPU `wl_shm` panel path (used whenever `--gpu-direct` is not
selected).  With `--gpu-direct`, `gpu-host` opens its own Vulkan/Wayland WSI
window and bridges SDL input directly to the same `panel.sock` protocol; this
directory is not the window/input owner then, though both paths deliver the
same `IDKY`/`IDPT`/`IDCR` records and the same device-direction scroll
convention.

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

The `panel` test is the headless verifier.  It performs 21 cases / 1429 checks:
2x2 colour block byte comparison, row-padded stride conversion, every-byte
segmented reads with interleaved `IDPW`/`IDSR`, payload bytes that imitate
control magic, zero/overflow/over-limit dimensions, reconnect sequence reset
and partial-frame discard, letterbox scaling, frame descriptor release and
DMA-BUF slot validation, evdev->HID mapping, key dedupe, XKB modifier
tracking, focus-loss key/button release, pointer mapping/buttons, 3K letterbox
geometry recompute, pointer leave/disconnect release state, both wheel
directions, per-frame axis accumulation/value120/relative direction, and
pointer coalescing under backpressure.

The `panel_e2e_test` executable is the cross-process end-to-end test (226
checks): forked producer over a session Unix socket, bounded connect retries,
1440x900 and 1280x720 BGRX->RGBA(alpha=255)->XRGB8888 validation, four corner
blocks and sequences, 2x2 and padded strides, split reads/writes, slow-client
latest-complete-frame backpressure, IDKY/IDPT/IDCR redraw readback, reconnect
sequence reset, focus-loss releases, and clean process/socket/pipe cleanup.

The Wayland window test was run against an isolated, unprivileged temporary
extraction of headless Weston 14 in a private `XDG_RUNTIME_DIR` at 2880x1800
and 3072x1920:
the `xdg_shell` configured size matches the presented `wl_shm` buffer, all
four rendered corner pixels match, and injected `wl_seat` keyboard, pointer,
button and scroll events reach the panel socket as `IDKY`/`IDPT`/`IDCR`.
The same test passes when built against wayland-client 1.18 headers and
wayland-protocols 1.20 (listener members for frame/value120/relative
direction and toplevel configure_bounds/wm_capabilities are compile-time
optional).  The client returns `77 BLOCKED` when `WAYLAND_DISPLAY` is
unavailable.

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

# Isolated headless Weston (never point this at the user's session):
export XDG_RUNTIME_DIR="$(mktemp -d /tmp/cider-panel-rt.XXXXXX)"; chmod 700 "$XDG_RUNTIME_DIR"
weston --backend=headless --renderer=pixman --width=2880 --height=1800 \
       --shell=kiosk-shell.so --socket=wayland-panel --no-config &
WAYLAND_DISPLAY=wayland-panel ./cider-panel-wayland \
       --socket "$XDG_RUNTIME_DIR/panel.sock" --width 2880 --height 1800
# --gpu-direct reuses the same isolated XDG_RUNTIME_DIR and WAYLAND_DISPLAY;
# gpu-host then owns the Vulkan/Wayland window instead of cider-panel-wayland.
```
