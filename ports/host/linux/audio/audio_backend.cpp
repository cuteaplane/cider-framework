// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: backend factory and availability probing.
//
// This translation unit is always compiled.  It dispatches to the PipeWire/ALSA
// factories only when the matching development package was present at
// configure time (CIDER_HAVE_PIPEWIRE / CIDER_HAVE_ALSA), so a host without
// those packages still builds a fully working null/file pipeline.  When a
// backend is requested explicitly but was not built, create_backend() reports
// it as BLOCKED (exit 77) rather than a programming error.

#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include "audio_backend.h"

namespace cider::audio {

const char* backend_kind_name(BackendKind kind) {
  switch (kind) {
    case BackendKind::kAuto:
      return "auto";
    case BackendKind::kNull:
      return "null";
    case BackendKind::kFile:
      return "file";
    case BackendKind::kPipeWire:
      return "pipewire";
    case BackendKind::kAlsa:
      return "alsa";
  }
  return "unknown";
}

BackendAvailability query_backend(BackendKind kind) {
  BackendAvailability a;
  switch (kind) {
    case BackendKind::kNull:
      a.compiled = true;
      a.runtime = true;
      a.detail = "always available (discards samples)";
      break;
    case BackendKind::kFile:
      a.compiled = true;
      a.runtime = true;
      a.detail = "always available (records S16 stereo WAV)";
      break;
    case BackendKind::kPipeWire:
#if defined(CIDER_HAVE_PIPEWIRE)
      a.compiled = true;
      a.runtime = true;  // libpipewire present; daemon availability is checked on connect
      a.detail = "libpipewire-0.3 found at build time";
#else
      a.compiled = false;
      a.runtime = false;
      a.detail = "libpipewire-0.3 development files not found at build time";
#endif
      break;
    case BackendKind::kAlsa:
#if defined(CIDER_HAVE_ALSA)
      a.compiled = true;
      a.runtime = (access("/dev/snd", F_OK) == 0);
      a.detail = a.runtime ? "libasound found; /dev/snd present"
                           : "libasound found but /dev/snd is not present";
#else
      a.compiled = false;
      a.runtime = false;
      a.detail = "alsa (libasound) development files not found at build time";
#endif
      break;
    case BackendKind::kAuto: {
      // Report the best compiled+runtime backend auto would pick.
      for (BackendKind candidate :
           {BackendKind::kPipeWire, BackendKind::kAlsa, BackendKind::kNull}) {
        BackendAvailability c = query_backend(candidate);
        if (c.compiled && c.runtime) return c;
      }
      a.compiled = true;
      a.runtime = true;
      a.detail = "falls back to null";
      break;
    }
  }
  return a;
}

AudioBackend* create_backend(BackendKind kind, const std::string& file_path, std::string* error,
                             bool* blocked) {
  if (blocked) *blocked = false;
  switch (kind) {
    case BackendKind::kNull:
      return create_null_backend();
    case BackendKind::kFile:
      return create_file_backend(file_path);
    case BackendKind::kPipeWire:
#if defined(CIDER_HAVE_PIPEWIRE)
      return create_pipewire_backend();
#else
      if (error)
        *error =
            "pipewire backend not built: libpipewire-0.3 development files were missing at build "
            "time";
      if (blocked) *blocked = true;
      return nullptr;
#endif
    case BackendKind::kAlsa:
#if defined(CIDER_HAVE_ALSA)
      return create_alsa_backend();
#else
      if (error)
        *error = "alsa backend not built: alsa (libasound) development files were missing at build "
                 "time";
      if (blocked) *blocked = true;
      return nullptr;
#endif
    case BackendKind::kAuto:
      // Prefer a real device; fall through to null.  The caller retries
      // start() on each candidate so a present-but-failing daemon falls back.
#if defined(CIDER_HAVE_PIPEWIRE)
      return create_pipewire_backend();
#elif defined(CIDER_HAVE_ALSA)
      return create_alsa_backend();
#else
      return create_null_backend();
#endif
  }
  return nullptr;
}

}  // namespace cider::audio
