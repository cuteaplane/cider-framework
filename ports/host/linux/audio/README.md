# Cider Framework Phase 2 task F: Linux audio (IDAU → PipeWire/ALSA)

This directory owns the Linux side of the speaker link described in
[`kernel/hostlink.h`](../../../../kernel/hostlink.h) lines 65-71, plus the
`pcm` verifier and the standalone x86_64 HAL build script.  Nothing outside
`ports/host/linux/audio/`, `scripts/cider-audio/` and `tests/guest/cider-audio/`
is modified.  CMake integration is the integrator's job (see the last section).

## Files

| File | Purpose |
|---|---|
| `spsc_ring_buffer.h` | Preallocated lock-free single-producer/single-consumer ring of 4-byte stereo frames; whole-frame drops (overrun) and silence fill (underrun) are counted. |
| `idau_decoder.{h,cpp}` | `IDAU` header parse + streaming PCM→frame decoder (arbitrary segmentation, residual bytes, illegal-parameter rejection). |
| `audio_backend.h` | Backend interface and the availability/factory API. |
| `audio_backend.cpp` | Factory/availability dispatch (always built); reports `77 BLOCKED` for a requested-but-unbuilt backend. |
| `backend_paced.cpp` | Hardware-free `null` and WAV `file` backends on a paced consumer thread (always built). |
| `backend_pipewire.cpp` | PipeWire backend; built only when `libpipewire-0.3` is found (`CIDER_HAVE_PIPEWIRE`). |
| `backend_alsa.cpp` | ALSA backend; built only when `alsa` is found (`CIDER_HAVE_ALSA`). |
| `backend_cli.cpp` | Runtime fallbacks through `pw-play` (`pipewire-cli`) and `aplay` (`alsa-cli`) when the development packages were absent at build time. |
| `audio_link.{h,cpp}` | Reader thread: Unix/TCP connect + reconnect, decodes IDAU and pushes frames into the ring. |
| `main.cpp` | `cider-audio-linux` player (`--probe`, `--demo`, `--input`, `--socket`, `--tcp`). |
| `CMakeLists.txt` | Standalone/component build glue. |

Test/verifier programs live in `tests/guest/cider-audio/`:
`pcm_test.cpp` (`pcm`), `pipewire_test.cpp` (`pipewire`), `alsa_test.cpp`
(`alsa`), and the shared `backend_smoke.h`.

## Wire format (`IDAU`, kernel/hostlink.h lines 105-115)

The guest's audio driver first writes 16 little-endian bytes —
`u32 'IDAU'`, `u32 sample rate`, `u32 channels`, `u32 bits per sample` — then
interleaved PCM, one write per IO cycle.  A Linux `read` may carry any number of
bytes.  The header follows `kernel/hostlink.h`: stereo, with **16 = signed
integer PCM** (iPad and Mac) or **32 = IEEE float PCM** (iPhone), both little
endian.  The decoder normalizes 32-bit float to 16-bit signed stereo (rounding
and clipping to full scale; NaN becomes silence), so the ring and every backend
consume one canonical format: 48 kHz (or the stream's given rate), 2 channels,
S16LE (`L`,`R` per frame, 4 bytes).  Any other channels/bits, a zero or
implausibly high sample rate, or a non-`IDAU` first word is rejected with a
diagnostic and the connection is dropped and retried.

## Pipeline

```
guest /dev/idroid-audio ──► hostlink audio socket ──► AudioLink (reader thread)
        16B IDAU header + PCM      (Unix / TCP)          │ IdauDecoder
                                                          ▼
                                            SpscRingBuffer (preallocated, lock-free)
                                                          │ pop / pop_with_silence
                                                          ▼
                         PipeWire RT callback │ ALSA write thread │ null │ WAV file
```

- **SPSC ring**: sized once (power of two).  `push()` writes whole frames and
  drops the remainder on overrun (counted); `pop_with_silence()` fills the tail
  with silence and counts the underrun.  The consumer path performs no blocking
  I/O, no dynamic allocation and no logging, so it is safe in a real-time
  callback.
- **Backends**: PipeWire's process callback or ALSA's write thread are the
  consumers; both drain the same ring, so accounting is identical.  The
  PipeWire stream advertises `media.type=Audio`, `media.category=Playback` and
  `media.role=Music` so WirePlumber / pipewire-media-session links the
  `AUTOCONNECT` stream to the default sink (without the media category the
  stream connects but stays unlinked and silent).  The ALSA backend opens
  `default`, or `CIDER_ALSA_DEVICE` when set (for example `plughw:0,0`),
  recovers xruns in place and retries the unplayed tail without dropping
  frames already taken from the ring, then drains before closing.
- **Runtime-tool fallbacks**: a Linux desktop often has PipeWire/ALSA runtimes
  without the `-dev` headers this component needs to compile the library
  backends.  `pipewire-cli` feeds raw S16LE stereo to PipeWire's own `pw-play`
  (attached to the default sink with the Playback/Music role) and `alsa-cli`
  feeds `aplay` (honouring `CIDER_ALSA_DEVICE`).  Both are compiled in
  unconditionally and used by `auto` only after the matching library backend;
  `query_backend` checks the tool is in `PATH` (`alsa-cli` also `/dev/snd`).
  A client that exits while opening its daemon/device is detected during start
  and auto falls through to the next backend.
- `null` discards and `file` records a canonical S16 stereo WAV (used for
  automated verification, including offline frequency analysis).
- **Auto vs explicit backend**: `--backend auto` tries PipeWire (library then
  `pw-play`), then ALSA (library then `aplay`), then `null` (printing a warning
  to stderr when it falls back to `null` after a real backend failed or was
  not built).  An explicit unsupported backend fails with a clear message and
  **exit 77 (BLOCKED)**; only auto mode falls back.

## Build and test (repository-external)

GCC 15:

```bash
cmake -S ports/host/linux/audio -B /tmp/cider-p2f-build \
      -DCMAKE_CXX_COMPILER=g++-15 -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/cider-p2f-build -j4
ctest --test-dir /tmp/cider-p2f-build --output-on-failure
```

Clang 21: the same with `-DCMAKE_CXX_COMPILER=clang++-21 -B /tmp/cider-p2f-build-clang`.

On this build host neither `libpipewire-0.3` nor `alsa` development files are
installed (only the PipeWire CLI tools and `/usr/bin/aplay` runtimes are
present), so both optional library backends are compiled out and the
`pipewire`/`alsa` tests report **77 BLOCKED**; the `pcm` test, the null/file
pipeline and the `pipewire-cli`/`alsa-cli` runtime-tool fallbacks build and
pass regardless (`--probe` shows whether `pw-play`/`aplay` are available).

### `pcm` verifier — what it checks

`pcm_test` (263 checks) covers: header parse; a partial (short) header; every-byte
and random 1-7-byte segmentation with residual bytes; a **5 s left 440 Hz / right
660 Hz** stereo signal recovered through the decoder and verified with a
Goertzel/DFT estimate (each channel within **≤ 2 Hz**, channel order, no
clipping); 32-bit IEEE float decoding with clipping, NaN and 8-byte residual
handling; ring overrun (whole-frame drop + count) and underrun (silence + count);
a slow-reader run proving frame alignment and total accounting; and a
disconnect→reconnect that must not leak the previous stream's residual bytes.

The `--demo` mode of `cider-audio-linux` runs the same 5 s signal all the way
through decoder → ring → `file` backend to a WAV, which can be re-analysed:

```bash
/tmp/cider-p2f-build/cider-audio-linux --demo --backend file --out /tmp/demo.wav
# → consumed=240000 expected=240000 overrun=0 ; WAV 48000 Hz stereo 5.000 s,
#   left 440.00 Hz / right 660.00 Hz, peak 12000 (no clipping)
```

## x86_64 AudioServerPlugIn build script

`scripts/cider-audio/build-x86_64-hal.sh` builds the guest HAL plug-in from the
existing `guest/audio/idroid_audio.c` + `guest/audio/Info-mac.plist` for
**x86_64** (the macOS arm64e build remains in `scripts/build-audio.sh`):

```bash
CIDER_AUDIO_HAL_OUT=/tmp/cider-p2f-hal scripts/cider-audio/build-x86_64-hal.sh
# → /tmp/cider-p2f-hal/iDroidAudio.driver/Contents/{MacOS/iDroidAudio,Info.plist}
```

It writes only to a repository-external output directory.  On macOS with `xcrun`
it builds natively.  On Linux it cross-compiles with `clang` + `ld64.lld` +
`python3` against a user-supplied macOS 15+ SDK: set `CIDER_MACOS_SDK` to the
SDK directory (or let it fall back to
`$CIDER_FULLROOT/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk`, with
`CIDER_FULLROOT` defaulting to `/tmp/mnt/fullroot`), then align/verify the
Mach-O bundle and ad-hoc signature.  Without the SDK or the required tools it
prints the missing items and exits **77 BLOCKED**.

## Runtime invocation

```bash
# Inspect compiled-in backends and runtime availability:
cider-audio-linux --probe

# Play the guest's real audio stream from the session socket.  Without
# --seconds this is a long-running speaker daemon (runs until SIGINT/SIGTERM);
# it waits up to 60 s for the guest to open /dev/idroid-audio and send its
# IDAU header (--wait-ms N overrides).
cider-audio-linux --socket "$XDG_RUNTIME_DIR/cider/<session>/sockets/audio.sock" \
                  --backend auto --ring-ms 1000

# Replay a captured IDAU stream to a WAV for analysis:
cider-audio-linux --input capture.idau --backend file --out replay.wav
```

Exit codes: `0` success, `1` error, `77` blocked (missing backend/development
package or unavailable runtime).

## CMake integration (for the integrator)

In [`ports/CMakeLists.txt`](../../../CMakeLists.txt), add one entry to
`CIDER_VERIFIED_COMPONENT_DIRS`:

```cmake
set(CIDER_VERIFIED_COMPONENT_DIRS
  # ...
  host/linux/audio
)
```

The existing `cider_add_optional_subdirectory("${component_dir}")` will mount
this component.  It defines:

- library `cider_audio_core` (public include dir `ports/host/linux/audio`);
- executable `cider-audio-linux`;
- executable `cider_pcm_test` and CTest test `pcm`;
- executables `cider_pipewire_test` / `cider_alsa_test` (CTest tests `pipewire`
  / `alsa`, with `SKIP_RETURN_CODE 77`).

PipeWire and ALSA are auto-detected with `pkg_check_modules`; each backend is
compiled in only when its development package is present, so the component
builds on hosts without them.  The component does not touch the default `cider`
target and does not change the upstream kernel build.
