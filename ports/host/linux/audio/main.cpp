// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: `cider-audio-linux`, the Linux audio player.
//
// It reads the guest's 'IDAU' audio stream (kernel/hostlink.h lines 65-71) from
// a Unix or TCP socket, decodes it, and plays it through a PipeWire, ALSA, null
// or WAV-file backend, buffered by a preallocated lock-free SPSC ring.  It also
// has two socket-free modes that make it testable on a bare host:
//
//   --demo            generate a 5 s left 440 Hz / right 660 Hz signal and run
//                     it through the decoder, ring and backend;
//   --input FILE      decode and play a captured 'IDAU' byte stream.
//
// Exit codes follow the Phase 2 audit contract: 0 success, 1 error, 77 BLOCKED
// for a missing backend/development package or an unavailable runtime.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "audio_backend.h"
#include "audio_link.h"
#include "idau_decoder.h"
#include "spsc_ring_buffer.h"

using namespace cider::audio;

namespace {

constexpr int kExitOk = 0;
constexpr int kExitError = 1;
constexpr int kExitBlocked = 77;
constexpr int kDefaultWaitMs = 60000;

volatile std::sig_atomic_t g_stop = 0;

void handle_stop_signal(int) { g_stop = 1; }

void print_run_id() {
  const char* run_id = std::getenv("CIDER_P2_RUN_ID");
  if (run_id && *run_id) std::printf("RUN_ID: %s\n", run_id);
}

BackendKind parse_backend(const std::string& s, bool* ok) {
  *ok = true;
  if (s == "auto") return BackendKind::kAuto;
  if (s == "null") return BackendKind::kNull;
  if (s == "file") return BackendKind::kFile;
  if (s == "pipewire") return BackendKind::kPipeWire;
  if (s == "alsa") return BackendKind::kAlsa;
  if (s == "pipewire-cli") return BackendKind::kPipeWireCli;
  if (s == "alsa-cli") return BackendKind::kAlsaCli;
  *ok = false;
  return BackendKind::kAuto;
}

// Decodes a complete IDAU byte stream into frames; returns false and reports on
// a decode error.
bool decode_all(const std::vector<std::uint8_t>& bytes, std::vector<StereoFrame>* frames,
                IdauFormat* format, std::string* error) {
  struct Collect : IdauDecoder::Sink {
    std::vector<StereoFrame>* out;
    IdauFormat fmt{};
    bool got = false;
    void on_format(const IdauFormat& f) override {
      fmt = f;
      got = true;
    }
    void on_frames(const StereoFrame* data, std::size_t count) override {
      out->insert(out->end(), data, data + count);
    }
  } sink;
  sink.out = frames;
  IdauDecoder decoder;
  const IdauError e = decoder.feed(bytes.data(), bytes.size(), sink);
  if (e != IdauError::kNone) {
    *error = std::string("IDAU decode error: ") + idau_error_name(e);
    return false;
  }
  if (!sink.got) {
    *error = "stream had no IDAU header";
    return false;
  }
  *format = sink.fmt;
  return true;
}

std::vector<std::uint8_t> make_demo_stream(double seconds, std::uint32_t rate, double f_left,
                                           double f_right, double amp) {
  std::vector<std::uint8_t> out;
  std::uint32_t words[4] = {kIdauMagic, rate, 2, 16};
  const auto* p = reinterpret_cast<const std::uint8_t*>(words);
  out.insert(out.end(), p, p + sizeof words);
  const std::size_t n = static_cast<std::size_t>(seconds * rate);
  const double two_pi = 2.0 * M_PI;
  for (std::size_t i = 0; i < n; ++i) {
    const double t = static_cast<double>(i) / rate;
    const auto l = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_left * t)));
    const auto r = static_cast<std::int16_t>(std::lround(amp * std::sin(two_pi * f_right * t)));
    out.push_back(static_cast<std::uint8_t>(l));
    out.push_back(static_cast<std::uint8_t>(static_cast<std::uint16_t>(l) >> 8));
    out.push_back(static_cast<std::uint8_t>(r));
    out.push_back(static_cast<std::uint8_t>(static_cast<std::uint16_t>(r) >> 8));
  }
  return out;
}

// A backend candidate list for the requested kind.  Auto tries real devices
// first and always ends with null so it cannot fail for lack of a sound card.
std::vector<BackendKind> candidates_for(BackendKind kind) {
  switch (kind) {
    case BackendKind::kAuto:
      return {BackendKind::kPipeWire, BackendKind::kPipeWireCli, BackendKind::kAlsa,
              BackendKind::kAlsaCli, BackendKind::kNull};
    default:
      return {kind};
  }
}

// Creates and starts a backend.  On explicit-backend failure returns nullptr and
// sets *exit_code to 77 (environment gap) with *error filled.
AudioBackend* start_backend(BackendKind requested, const std::string& out_path,
                            const AudioFormat& format, SpscRingBuffer& ring, std::string* error,
                            int* exit_code) {
  *exit_code = kExitBlocked;
  std::string last;
  for (BackendKind kind : candidates_for(requested)) {
    std::string create_err;
    bool blocked = false;
    AudioBackend* backend = create_backend(kind, out_path, &create_err, &blocked);
    if (!backend) {
      last = create_err;
      if (requested != BackendKind::kAuto) {
        *error = create_err;
        return nullptr;
      }
      continue;  // auto: try the next candidate
    }
    std::string start_err;
    if (backend->start(format, ring, &start_err)) {
      if (requested == BackendKind::kAuto && kind == BackendKind::kNull && !last.empty()) {
        std::fprintf(stderr,
                     "cider-audio-linux: warning: real backends unavailable (%s); using null\n",
                     last.c_str());
      }
      return backend;
    }
    last = std::string(backend_kind_name(kind)) + ": " + start_err;
    delete backend;
    if (requested != BackendKind::kAuto) {
      *error = last;
      return nullptr;
    }
  }
  *error = last.empty() ? "no usable backend" : last;
  return nullptr;
}

int run_stream(const std::vector<std::uint8_t>& bytes, BackendKind requested,
               const std::string& out_path) {
  std::vector<StereoFrame> frames;
  IdauFormat fmt{};
  std::string err;
  if (!decode_all(bytes, &frames, &fmt, &err)) {
    std::fprintf(stderr, "cider-audio-linux: %s\n", err.c_str());
    return kExitError;
  }
  // The decoder normalizes S16 and F32 wire streams to S16 stereo frames, so
  // the backend format is always 16-bit regardless of the wire encoding.
  AudioFormat format{fmt.sample_rate, fmt.channels, 16};
  std::printf("cider-audio-linux: stream %u Hz, %u ch, %u bit, %zu frames (%.2f s)\n",
              fmt.sample_rate, fmt.channels, fmt.bits_per_sample, frames.size(),
              double(frames.size()) / fmt.sample_rate);

  SpscRingBuffer ring(frames.empty() ? 1024 : frames.size() + 1);
  const std::size_t total = frames.size();
  if (total > 0) ring.push(frames.data(), total);

  std::string start_err;
  int exit_code = kExitBlocked;
  AudioBackend* backend = start_backend(requested, out_path, format, ring, &start_err, &exit_code);
  if (!backend) {
    std::fprintf(stderr, "77 BLOCKED: %s\n", start_err.c_str());
    return exit_code;
  }
  std::printf("cider-audio-linux: backend = %s\n", backend->name());

  // Wait for the backend to drain the buffer in real time.
  const std::size_t expect = total;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(static_cast<long>(total * 1000 / format.sample_rate) +
                                                  3000);
  while (backend->frames_consumed() < expect &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const std::uint64_t consumed = backend->frames_consumed();
  std::string status = backend->status();
  backend->stop();
  delete backend;

  std::printf("cider-audio-linux: %s\n", status.c_str());
  const std::uint64_t over = ring.overrun_frames();
  const std::uint64_t under = ring.underrun_frames();
  std::printf("cider-audio-linux: consumed=%llu expected=%zu overrun=%llu underrun=%llu\n",
              static_cast<unsigned long long>(consumed), expect,
              static_cast<unsigned long long>(over), static_cast<unsigned long long>(under));
  // A clean offline replay: everything drained, nothing dropped or padded.
  if (consumed + 1 >= expect && over == 0) {
    std::printf("cider-audio-linux: OK\n");
    return kExitOk;
  }
  std::fprintf(stderr, "cider-audio-linux: replay incomplete (consumed %llu of %zu, overrun %llu)\n",
               static_cast<unsigned long long>(consumed), expect,
               static_cast<unsigned long long>(over));
  return kExitError;
}

int run_socket(const std::string& unix_path, const std::string& tcp_host, int tcp_port, bool tcp,
               BackendKind requested, const std::string& out_path, int ring_ms, double run_seconds,
               int wait_ms) {
  // Ring: about ring_ms of stereo audio, a power of two.
  const std::size_t ring_frames =
      static_cast<std::size_t>(48000) * static_cast<std::size_t>(ring_ms) / 1000;
  SpscRingBuffer ring(ring_frames ? ring_frames : 48000);

  AudioLinkConfig cfg;
  cfg.tcp = tcp;
  cfg.unix_path = unix_path;
  cfg.tcp_host = tcp_host;
  cfg.tcp_port = tcp_port;
  AudioLink link(cfg, ring);
  link.start();

  // Desktop boot and first playback can be minutes apart. Bound shutdown
  // latency even when CoreAudio never starts or the HAL stays idle.
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
  while (!g_stop && !link.has_format()) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now()).count();
    if (wait_ms >= 0 && left <= 0) break;
    link.wait_for_format(wait_ms < 0 || left > 100 ? 100 : static_cast<int>(left));
  }
  if (g_stop) {
    link.stop();
    return kExitOk;
  }
  if (!link.has_format()) {
    link.stop();
    std::fprintf(stderr,
                 "77 BLOCKED: no audio stream within %d ms (could not reach %s and read an IDAU "
                 "header)\n",
                 wait_ms,
                 tcp ? (tcp_host + ":" + std::to_string(tcp_port)).c_str() : unix_path.c_str());
    return kExitBlocked;
  }
  const IdauFormat fmt = link.format();
  AudioFormat format{fmt.sample_rate, fmt.channels, 16};
  std::printf("cider-audio-linux: connected, stream %u Hz, %u ch, %u bit\n", fmt.sample_rate,
              fmt.channels, fmt.bits_per_sample);

  std::string start_err;
  int exit_code = kExitBlocked;
  AudioBackend* backend = start_backend(requested, out_path, format, ring, &start_err, &exit_code);
  if (!backend) {
    link.stop();
    std::fprintf(stderr, "77 BLOCKED: %s\n", start_err.c_str());
    return exit_code;
  }
  std::printf("cider-audio-linux: backend = %s\n", backend->name());

  if (run_seconds > 0) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(static_cast<long>(run_seconds * 1000));
    while (!g_stop && std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
  } else {
    // Long-running speaker daemon: the guest link stays open through silence
    // (between sounds and while paused), so keep playing until terminated.
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }

  std::string status = backend->status();
  backend->stop();
  delete backend;
  link.stop();

  std::printf("cider-audio-linux: %s\n", status.c_str());
  std::printf("cider-audio-linux: connections=%llu frames_pushed=%llu decode_errors=%llu\n",
              static_cast<unsigned long long>(link.connections()),
              static_cast<unsigned long long>(link.frames_pushed()),
              static_cast<unsigned long long>(link.decode_errors()));
  if (link.decode_errors() > 0) {
    std::fprintf(stderr, "cider-audio-linux: last error: %s\n", link.last_error().c_str());
    return kExitError;
  }
  return kExitOk;
}

int probe() {
  std::printf("cider-audio-linux backend availability:\n");
  for (BackendKind kind : {BackendKind::kPipeWire, BackendKind::kPipeWireCli, BackendKind::kAlsa,
                           BackendKind::kAlsaCli, BackendKind::kNull, BackendKind::kFile}) {
    const BackendAvailability a = query_backend(kind);
    std::printf("  %-9s compiled=%s runtime=%s  %s\n", backend_kind_name(kind),
                a.compiled ? "yes" : "no ", a.runtime ? "yes" : "no ", a.detail.c_str());
  }
  return kExitOk;
}

void usage() {
  std::fprintf(
      stderr,
      "usage: cider-audio-linux [--probe] [--demo] [--input FILE | --socket PATH | --tcp HOST:PORT]\n"
      "       [--backend auto|null|file|pipewire|alsa|pipewire-cli|alsa-cli] [--out FILE.wav]\n"
      "       [--ring-ms N] [--seconds N] [--wait-ms N|forever]\n");
}

}  // namespace

int main(int argc, char** argv) {
  bool demo = false;
  bool do_probe = false;
  std::string input_path;
  std::string unix_path;
  std::string tcp_spec;
  std::string out_path;
  std::string backend_arg = "auto";
  int ring_ms = 1000;
  double seconds = 0.0;
  int wait_ms = kDefaultWaitMs;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&](const char* name) -> std::string {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "cider-audio-linux: %s needs a value\n", name);
        std::exit(kExitError);
      }
      return argv[++i];
    };
    if (a == "--probe")
      do_probe = true;
    else if (a == "--demo")
      demo = true;
    else if (a == "--input")
      input_path = next("--input");
    else if (a == "--socket")
      unix_path = next("--socket");
    else if (a == "--tcp")
      tcp_spec = next("--tcp");
    else if (a == "--backend")
      backend_arg = next("--backend");
    else if (a == "--out")
      out_path = next("--out");
    else if (a == "--ring-ms")
      ring_ms = std::atoi(next("--ring-ms").c_str());
    else if (a == "--seconds")
      seconds = std::atof(next("--seconds").c_str());
    else if (a == "--wait-ms") {
      const auto value = next("--wait-ms");
      wait_ms = value == "forever" ? -1 : std::max(0, std::atoi(value.c_str()));
    } else if (a == "-h" || a == "--help") {
      usage();
      return kExitOk;
    } else {
      std::fprintf(stderr, "cider-audio-linux: unknown argument '%s'\n", a.c_str());
      usage();
      return kExitError;
    }
  }

  bool ok = false;
  BackendKind requested = parse_backend(backend_arg, &ok);
  if (!ok) {
    std::fprintf(stderr, "cider-audio-linux: unknown backend '%s'\n", backend_arg.c_str());
    return kExitError;
  }
  // Naming a WAV output selects the file backend.
  if (!out_path.empty() && requested == BackendKind::kAuto) requested = BackendKind::kFile;

  std::signal(SIGINT, handle_stop_signal);
  std::signal(SIGTERM, handle_stop_signal);

  print_run_id();

  if (do_probe) return probe();

  if (demo) {
    const auto bytes = make_demo_stream(5.0, 48000, 440.0, 660.0, 12000.0);
    return run_stream(bytes, requested, out_path);
  }

  if (!input_path.empty()) {
    std::FILE* f = std::fopen(input_path.c_str(), "rb");
    if (!f) {
      std::fprintf(stderr, "cider-audio-linux: cannot open '%s'\n", input_path.c_str());
      return kExitError;
    }
    std::vector<std::uint8_t> bytes;
    std::uint8_t chunk[65536];
    std::size_t n;
    while ((n = std::fread(chunk, 1, sizeof chunk, f)) > 0) bytes.insert(bytes.end(), chunk, chunk + n);
    std::fclose(f);
    return run_stream(bytes, requested, out_path);
  }

  if (!unix_path.empty() || !tcp_spec.empty()) {
    bool tcp = !tcp_spec.empty();
    std::string host = "127.0.0.1";
    int port = 0;
    if (tcp) {
      const auto colon = tcp_spec.rfind(':');
      if (colon == std::string::npos) {
        std::fprintf(stderr, "cider-audio-linux: --tcp wants HOST:PORT\n");
        return kExitError;
      }
      host = tcp_spec.substr(0, colon);
      port = std::atoi(tcp_spec.substr(colon + 1).c_str());
    }
    return run_socket(unix_path, host, port, tcp, requested, out_path, ring_ms, seconds,
                      wait_ms);
  }

  std::fprintf(stderr, "cider-audio-linux: nothing to do (use --probe, --demo, --input, --socket or --tcp)\n");
  usage();
  return kExitError;
}
