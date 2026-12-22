// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: Linux audio playback backend interface.
//
// The reader thread decodes the 'IDAU' stream and pushes stereo frames into an
// SpscRingBuffer.  An AudioBackend is the consumer: PipeWire (a real-time
// process callback), ALSA (a dedicated write thread), or the two hardware-free
// backends used for automated checks (null and WAV file recording).  Every
// backend pulls from the same preallocated ring, so underrun/silence and
// overrun/whole-frame-drop accounting is identical regardless of how the
// samples reach the sound card.

#pragma once

#include <cstdint>
#include <string>

#include "spsc_ring_buffer.h"

namespace cider::audio {

struct AudioFormat {
  std::uint32_t sample_rate = 48000;
  std::uint32_t channels = 2;
  std::uint32_t bits_per_sample = 16;
};

enum class BackendKind {
  kAuto,
  kNull,
  kFile,
  kPipeWire,
  kAlsa,
  kPipeWireCli,  // pw-play from PipeWire's runtime tools (no -dev package needed)
  kAlsaCli,      // aplay from alsa-utils (no -dev package needed)
};

const char* backend_kind_name(BackendKind kind);

// Whether a backend is usable on this build and host, without opening a device.
struct BackendAvailability {
  bool compiled = false;  // its sources/development package were available at build time
  bool runtime = false;   // a plausible runtime (library/device) is present
  std::string detail;     // human-readable diagnostic (missing package, etc.)
};

BackendAvailability query_backend(BackendKind kind);

class AudioBackend {
 public:
  virtual ~AudioBackend() = default;

  // Human name, e.g. "pipewire", "alsa", "null", "file".
  virtual const char* name() const = 0;

  // Begin consuming frames from `ring` into the output.  Called once.  Returns
  // false and fills *error when the device/library cannot be opened.
  virtual bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) = 0;

  // Stop consuming and join/release the device.  Idempotent.
  virtual void stop() = 0;

  // Frames handed to the device so far (including underrun silence).
  virtual std::uint64_t frames_consumed() const { return 0; }

  // One-line status for the run summary (underruns, xruns, frames written...).
  virtual std::string status() const { return {}; }
};

// Per-backend factories.  The PipeWire/ALSA ones only exist when the matching
// development package was found at build time (see CMakeLists.txt); the factory
// translation unit guards those calls with the same macros.
AudioBackend* create_null_backend();
AudioBackend* create_file_backend(const std::string& path);
AudioBackend* create_pipewire_cli_backend();
AudioBackend* create_alsa_cli_backend();

// Looks up an executable in PATH (or returns true for a path containing '/'),
// without executing it.  Used by the CLI-tool fallback backends.
bool find_executable_in_path(const std::string& name, std::string* path = nullptr);

#if defined(CIDER_HAVE_PIPEWIRE)
AudioBackend* create_pipewire_backend();
#endif
#if defined(CIDER_HAVE_ALSA)
AudioBackend* create_alsa_backend();
#endif

// Creates a backend.  On failure returns nullptr and fills *error; sets
// *blocked = true when the failure is an environment gap (missing development
// package or unavailable runtime) that should map to exit code 77 (BLOCKED),
// rather than a programming error (exit 1).
AudioBackend* create_backend(BackendKind kind, const std::string& file_path, std::string* error,
                             bool* blocked);

}  // namespace cider::audio
