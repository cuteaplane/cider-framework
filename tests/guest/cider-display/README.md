# `tests/guest/cider-display` — x86_64 macOS display + HID probe

Guest-side probe for Phase 2 task D (P2-2). It runs **inside** the macOS guest,
against the real Cider-published IOKit services, and is the counterpart of the
host-side [`surface_display_test`](../../../ports/upstream/devices/display/README.md).

## What it does

`display_hid_probe.c`:

1. **Display.** Matches `IONDRVFramebuffer` (class chain includes
   `IOFramebuffer`; `IOMobileFramebufferShim` accepted as a phone-style
   fallback), opens its user client, reads `IOFBWidth`/`IOFBHeight`, and maps the
   framebuffer's VRAM with `IOConnectMapMemory64(..., 110 /* kIOFBMemoryTypeVRAM */, ...)`.
   It paints random 2x2 BGRX colour blocks and four corner tags whose bytes
   encode a frame counter, so the host verifier can read exact colours and tell
   frames apart.
2. **IOSurface.** Creates a 64x64 `BGRA` `IOSurface`, fills it with random
   colour blocks under `IOSurfaceLock`, and reads them back — the guest-side
   half of the host's `surface` test (shared surface memory, layout, locks).
3. **HID.** Opens `IOHIDEventSystemClient`s matched to the keyboard
   (`PrimaryUsagePage 0x01 / PrimaryUsage 0x06`) and pointer
   (`0x01 / 0x02`) services, and on the next key press draws a fresh random
   colour at the coordinates the key names. The host reads the changed frame
   back and compares the colour byte-for-byte ("按键触发的画面变化").

The exact class names, selector numbers and field offsets the kernel side uses
are asserted on the host in `ports/upstream/devices/display/intel_fb_test.cpp`
and exercised end-to-end in `surface_display_test`.

## Building

The probe targets the macOS SDK and is **not** built on a plain Linux host.
On a licensing-compliant build machine with an x86_64 macOS SDK:

```bash
SDK="$(xcrun --sdk macosx --show-sdk-path)"
xcrun --sdk macosx clang -arch x86_64 -isysroot "$SDK" -O2 \
  -o display_hid_probe display_hid_probe.c -framework CoreFoundation -framework IOKit -framework IOSurface
# then code-sign per the session's policy before installing into the guest.
```

## Checking on Linux (no SDK)

```bash
./syntax_check.sh
```

With `xcrun` present it performs a real `-fsyntax-only` compile; otherwise it
does a structural check (balanced delimiters, required API surface, the memory
type and usage pairs the host tests also use) so the source stays clean to hand
to the SDK build machine. Nothing here produces a macOS binary on Linux and no
macOS materials are required.
