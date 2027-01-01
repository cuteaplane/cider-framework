// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task F: playback through the system audio clients.
//
// A Linux desktop often has the PipeWire/ALSA runtime tools installed without
// the -dev packages this component uses to compile its library backends.  When
// those packages are absent, auto mode can still reach the real speaker through
// PipeWire's own `pw-play` (or ALSA's `aplay`): the backend spawns the client
// once, feeds it raw S16LE stereo PCM on stdin at the stream rate, and lets the
// client attach to the default sink/device with its normal session-manager
// routing.  The child is short-lived, drained on stop, and its pipe is
// non-blocking with poll() so stopping never hangs even if the client stalls.
//
// Built unconditionally; `query_backend` reports whether the client binary is
// present in PATH (and /dev/snd for aplay).

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "audio_backend.h"

namespace cider::audio {
namespace {

class CliToolBackend final : public AudioBackend {
 public:
  CliToolBackend(std::string label, std::string program, std::vector<std::string> args)
      : label_(std::move(label)), program_(std::move(program)), args_(std::move(args)) {}
  ~CliToolBackend() override { stop(); }

  const char* name() const override { return label_.c_str(); }

  bool start(const AudioFormat& format, SpscRingBuffer& ring, std::string* error) override {
    if (thread_.joinable() || pid_ > 0) {
      if (error) *error = label_ + " backend already started";
      return false;
    }
    if (format.channels != 2 || format.bits_per_sample != 16) {
      if (error) *error = label_ + " backend supports only 16-bit stereo";
      return false;
    }
    if (format.sample_rate == 0 || format.sample_rate > 768000) {
      if (error) *error = label_ + " backend got an invalid sample rate";
      return false;
    }
    std::string exe;
    if (!find_executable_in_path(program_, &exe)) {
      if (error) *error = program_ + " not found in PATH";
      return false;
    }

    std::vector<std::string> argv_str;
    argv_str.reserve(args_.size() + 1);
    argv_str.push_back(program_);
    for (const std::string& arg : args_) {
      argv_str.push_back(arg == "{rate}" ? std::to_string(format.sample_rate) : arg);
    }
    std::vector<char*> argv;
    argv.reserve(argv_str.size() + 1);
    for (std::string& arg : argv_str) argv.push_back(arg.data());
    argv.push_back(nullptr);

    int pipefd[2];
    if (::pipe(pipefd) != 0) {
      if (error) *error = std::string("pipe: ") + std::strerror(errno);
      return false;
    }
    ::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    const pid_t pid = ::fork();
    if (pid < 0) {
      if (error) *error = std::string("fork: ") + std::strerror(errno);
      ::close(pipefd[0]);
      ::close(pipefd[1]);
      return false;
    }
    if (pid == 0) {
      // Child: only async-signal-safe calls between fork and exec.
      ::close(pipefd[1]);
      if (::dup2(pipefd[0], STDIN_FILENO) < 0) ::_exit(127);
      if (pipefd[0] != STDIN_FILENO) ::close(pipefd[0]);
      const int devnull = ::open("/dev/null", O_WRONLY);
      if (devnull >= 0) {
        ::dup2(devnull, STDOUT_FILENO);
        if (devnull != STDOUT_FILENO) ::close(devnull);
      }
      ::execv(exe.c_str(), argv.data());
      ::_exit(127);
    }

    ::close(pipefd[0]);
    const int flags = ::fcntl(pipefd[1], F_GETFL, 0);
    if (flags >= 0) ::fcntl(pipefd[1], F_SETFL, flags | O_NONBLOCK);
#ifdef F_SETPIPE_SZ
    // Keep read-ahead short so the ring stays the clock and a stop drains in
    // well under a second; best-effort (a kernel may refuse the smaller size).
    ::fcntl(pipefd[1], F_SETPIPE_SZ, 16384);
#endif
    write_fd_ = pipefd[1];
    pid_ = pid;
    ring_ = &ring;
    format_ = format;
    bytes_out_.store(0, std::memory_order_relaxed);
    write_failed_.store(false, std::memory_order_relaxed);
    period_frames_ = format_.sample_rate / 100;  // 10 ms
    if (period_frames_ == 0) period_frames_ = 1;
    scratch_.assign(period_frames_, StereoFrame{});

    // Handshake: a client that cannot reach its daemon/device exits on its own
    // after a short libpipewire/libasound attempt (~190-240 ms measured for
    // pw-play/aplay).  Wait long enough to observe that and report a start
    // failure, so auto mode falls through instead of staying on a dead pipe.
    // Healthy starts wait this once; the 1 s ring absorbs it.
    int child_status = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    while (std::chrono::steady_clock::now() < deadline) {
      const pid_t r = ::waitpid(pid_, &child_status, WNOHANG);
      if (r == pid_) {
        pid_ = -1;
        ::close(write_fd_);
        write_fd_ = -1;
        if (error) *error = program_ + " exited before accepting audio";
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    if (write_fd_ < 0) {
      if (error) *error = label_ + " output pipe is closed";
      return false;
    }
    running_.store(true, std::memory_order_relaxed);
    thread_ = std::thread([this] { loop(); });
    return true;
  }

  void stop() override {
    if (thread_.joinable()) {
      running_.store(false, std::memory_order_relaxed);
      thread_.join();
    }
    if (write_fd_ >= 0) {
      ::close(write_fd_);
      write_fd_ = -1;
    }
    if (pid_ > 0) {
      // EOF lets the client drain its own buffer and exit; bound the wait.
      int status = 0;
      bool reaped = false;
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
      while (std::chrono::steady_clock::now() < deadline) {
        const pid_t r = ::waitpid(pid_, &status, WNOHANG);
        if (r == pid_ || (r < 0 && errno == ECHILD)) {
          reaped = true;
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
      if (!reaped) {
        ::kill(pid_, SIGTERM);
        const auto term_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
        while (std::chrono::steady_clock::now() < term_deadline) {
          const pid_t r = ::waitpid(pid_, &status, WNOHANG);
          if (r == pid_ || (r < 0 && errno == ECHILD)) {
            reaped = true;
            break;
          }
          std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
      }
      if (!reaped) {
        ::kill(pid_, SIGKILL);
        ::waitpid(pid_, &status, 0);
      }
      pid_ = -1;
    }
    ring_ = nullptr;
  }

  std::string status() const override {
    std::string s =
        "frames=" + std::to_string(bytes_out_.load(std::memory_order_relaxed) / 4) +
        " overrun=" + std::to_string(ring_ ? ring_->overrun_frames() : 0) +
        " underrun=" + std::to_string(ring_ ? ring_->underrun_frames() : 0);
    if (write_failed_.load(std::memory_order_relaxed)) s += " write_failed=1";
    return s;
  }

  std::uint64_t frames_consumed() const override {
    return bytes_out_.load(std::memory_order_relaxed) / 4;
  }

 private:
  void loop() {
    // A client that exits early closes the pipe: turn EPIPE into an error
    // instead of killing the whole player with SIGPIPE.
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &block, nullptr);

    const std::size_t period_bytes = period_frames_ * sizeof(StereoFrame);
    while (running_.load(std::memory_order_relaxed)) {
      ring_->pop_with_silence(scratch_.data(), period_frames_);
      const auto* src = reinterpret_cast<const std::uint8_t*>(scratch_.data());
      std::size_t offset = 0;
      while (offset < period_bytes && running_.load(std::memory_order_relaxed)) {
        pollfd pfd{write_fd_, POLLOUT, 0};
        const int ready = ::poll(&pfd, 1, 100);
        if (ready < 0) {
          if (errno == EINTR) continue;
          write_failed_.store(true, std::memory_order_relaxed);
          return;
        }
        if (ready == 0) continue;  // timeout: re-check running_
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
          write_failed_.store(true, std::memory_order_relaxed);
          return;
        }
        const ssize_t wrote = ::write(write_fd_, src + offset, period_bytes - offset);
        if (wrote > 0) {
          offset += static_cast<std::size_t>(wrote);
          bytes_out_.fetch_add(static_cast<std::uint64_t>(wrote), std::memory_order_relaxed);
        } else if (wrote < 0 &&
                   (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
          continue;
        } else {
          write_failed_.store(true, std::memory_order_relaxed);
          return;
        }
      }
    }
  }

  std::string label_;
  std::string program_;
  std::vector<std::string> args_;
  SpscRingBuffer* ring_ = nullptr;
  AudioFormat format_{};
  std::atomic<bool> running_{false};
  std::atomic<bool> write_failed_{false};
  std::atomic<std::uint64_t> bytes_out_{0};
  std::thread thread_;
  std::size_t period_frames_ = 0;
  std::vector<StereoFrame> scratch_;
  int write_fd_ = -1;
  pid_t pid_ = -1;
};

}  // namespace

AudioBackend* create_pipewire_cli_backend() {
  std::vector<std::string> args{"--raw", "--format", "s16", "--rate", "{rate}", "--channels", "2"};
  const char* target = std::getenv("CIDER_PIPEWIRE_TARGET");
  if (target && *target) args.push_back(std::string("--target=") + target);
  args.push_back("-");
  return new CliToolBackend("pipewire-cli", "pw-play", std::move(args));
}

AudioBackend* create_alsa_cli_backend() {
  std::vector<std::string> args{"-q", "-t", "raw", "-f", "S16_LE", "-r", "{rate}", "-c", "2"};
  const char* device = std::getenv("CIDER_ALSA_DEVICE");
  if (device && *device) {
    args.push_back("-D");
    args.push_back(device);
  }
  return new CliToolBackend("alsa-cli", "aplay", std::move(args));
}

}  // namespace cider::audio
