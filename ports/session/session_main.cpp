// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 session manager CLI / test tool (`cider_session_test`).
//
// This tool is a Linux host process. It never prints the official three-line
// welcome banner: that output belongs to `cider` alone (see ports/runner/cli.cpp).

#include "session/session.h"

#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

int cider_session_self_test();  // session_test.cpp

namespace {

constexpr int kExitUsage = 2;
constexpr int kExitError = 4;

constexpr const char* kUsage =
    "Usage: cider_session_test <command> [options]\n"
    "  --self-test                 run the isolated session test suite\n"
    "  create [--base DIR] [--source DIR] [--disk-base DIR] [--label L]\n"
    "         [--report FILE]      create a private session, print its dir\n"
    "  inspect DIR                 validate and describe a session\n"
    "  destroy DIR                 remove a session owned by this user\n"
    "  cleanup [--base DIR]        remove this user's dead-owner sessions\n"
    "  hold --base DIR --source DIR [--report FILE] [--seconds N]\n"
    "                              create a session and wait (test holder)\n"
    "  run --session DIR [--timeout MS] [--stdout NAME] [--stderr NAME]\n"
    "      -- PROGRAM [ARGS...]    run a child in the session, print exit code\n"
    "  device-plan --session DIR [--panel-socket PATH] [--audio-socket PATH]\n"
    "      [--hold-ms MS] [--report FILE]\n"
    "                              resolve and apply-free device link plan\n";

int fail(const std::string& message) {
  std::fprintf(stderr, "cider_session_test: %s\n", message.c_str());
  return kExitError;
}

bool write_report(const std::string& path, const std::string& text) {
  if (path.empty()) {
    std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
    return true;
  }
  std::FILE* file = std::fopen(path.c_str(), "we");
  if (file == nullptr) {
    return false;
  }
  const bool ok = std::fwrite(text.data(), 1, text.size(), file) == text.size();
  return std::fclose(file) == 0 && ok;
}

void sleep_ms(int ms) {
  if (ms <= 0) {
    return;
  }
  const struct timespec ts = {ms / 1000, static_cast<long>(ms % 1000) * 1000L * 1000L};
  ::nanosleep(&ts, nullptr);
}

int cmd_create(int argc, char** argv) {
  cider::session::CreateOptions options;
  std::string report;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto take = [&](const char* name, std::string& out) -> bool {
      if (arg == name && i + 1 < argc) {
        out = argv[++i];
        return true;
      }
      const std::string prefix = std::string(name) + "=";
      if (arg.rfind(prefix, 0) == 0) {
        out = std::string(arg.substr(prefix.size()));
        return true;
      }
      return false;
    };
    if (take("--base", options.base_dir) || take("--source", options.source_root) ||
        take("--disk-base", options.disk_base) || take("--label", options.label) ||
        take("--report", report)) {
      continue;
    }
    std::fprintf(stderr, "cider_session_test: unknown create option %s\n", argv[i]);
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  const auto status = cider::session::create_session(options, session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("create failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  if (!write_report(report, session.layout.dir + "\n")) {
    return fail("cannot write report");
  }
  return 0;
}

int cmd_inspect(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "cider_session_test: inspect requires a session directory\n");
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  const auto status = cider::session::open_session(argv[1], session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("inspect failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  std::printf("id=%s\nowner_pid=%d\ndir=%s\nroot=%s\nshm=%s\nlogs=%s\nsockets=%s\ndisk=%s\n",
              session.id.c_str(), static_cast<int>(session.owner_pid),
              session.layout.dir.c_str(), session.layout.root.c_str(),
              session.layout.shm.c_str(), session.layout.logs.c_str(),
              session.layout.sockets.c_str(), session.layout.disk.c_str());
  return 0;
}

int cmd_destroy(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "cider_session_test: destroy requires a session directory\n");
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  auto status = cider::session::open_session(argv[1], session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("destroy failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  status = cider::session::destroy_session(session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("destroy failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  return 0;
}

int cmd_cleanup(int argc, char** argv) {
  std::string base;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--base" && i + 1 < argc) {
      base = argv[++i];
    } else if (arg.rfind("--base=", 0) == 0) {
      base = std::string(arg.substr(7));
    } else {
      std::fprintf(stderr, "cider_session_test: unknown cleanup option %s\n", argv[i]);
      return kExitUsage;
    }
  }
  if (base.empty()) {
    base = cider::session::default_base_dir();
  }
  std::size_t removed = 0;
  std::string error;
  const auto status = cider::session::cleanup_owned_sessions(base, removed, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("cleanup failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  std::printf("removed %zu\n", removed);
  return 0;
}

int cmd_hold(int argc, char** argv) {
  cider::session::CreateOptions options;
  std::string report;
  int seconds = 60;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto take = [&](const char* name, std::string& out) -> bool {
      if (arg == name && i + 1 < argc) {
        out = argv[++i];
        return true;
      }
      const std::string prefix = std::string(name) + "=";
      if (arg.rfind(prefix, 0) == 0) {
        out = std::string(arg.substr(prefix.size()));
        return true;
      }
      return false;
    };
    std::string seconds_text;
    if (take("--base", options.base_dir) || take("--source", options.source_root) ||
        take("--disk-base", options.disk_base) || take("--report", report) ||
        take("--seconds", seconds_text)) {
      if (!seconds_text.empty()) {
        seconds = std::atoi(seconds_text.c_str());
      }
      continue;
    }
    std::fprintf(stderr, "cider_session_test: unknown hold option %s\n", argv[i]);
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  const auto status = cider::session::create_session(options, session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("hold create failed (") +
                cider::session::status_name(status) + "): " + error);
  }
  if (!write_report(report, session.layout.dir + "\n")) {
    return fail("cannot write report");
  }
  for (int i = 0; i < seconds * 10; ++i) {
    sleep_ms(100);
  }
  return 0;
}

int cmd_run(int argc, char** argv) {
  std::string session_dir;
  std::string stdout_name = "child.out";
  std::string stderr_name = "child.err";
  int timeout_ms = 0;
  int i = 1;
  bool raw = false;
  std::vector<std::string> program;
  for (; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (raw) {
      program.emplace_back(argv[i]);
      continue;
    }
    if (arg == "--") {
      raw = true;
      continue;
    }
    auto take = [&](const char* name, std::string& out) -> bool {
      if (arg == name && i + 1 < argc) {
        out = argv[++i];
        return true;
      }
      const std::string prefix = std::string(name) + "=";
      if (arg.rfind(prefix, 0) == 0) {
        out = std::string(arg.substr(prefix.size()));
        return true;
      }
      return false;
    };
    std::string timeout_text;
    if (take("--session", session_dir) || take("--timeout", timeout_text) ||
        take("--stdout", stdout_name) || take("--stderr", stderr_name)) {
      if (!timeout_text.empty()) {
        timeout_ms = std::atoi(timeout_text.c_str());
      }
      continue;
    }
    std::fprintf(stderr, "cider_session_test: unknown run option %s\n", argv[i]);
    return kExitUsage;
  }
  if (session_dir.empty() || program.empty()) {
    std::fprintf(stderr, "cider_session_test: run requires --session DIR -- PROGRAM\n");
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  auto status = cider::session::open_session(session_dir, session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("run open failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  cider::session::LaunchOptions options;
  options.argv = program;
  options.stdout_name = stdout_name;
  options.stderr_name = stderr_name;
  options.timeout_ms = timeout_ms;
  cider::session::LaunchResult result;
  status = cider::session::run_session_child(session, options, result, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("run failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  std::printf("exit %d signaled %d timeout %d\n", result.exit_code,
              result.signaled ? 1 : 0, result.timed_out ? 1 : 0);
  std::fflush(stdout);
  return result.exit_code & 0xff;
}

int cmd_device_plan(int argc, char** argv) {
  std::string session_dir;
  std::string panel;
  std::string audio;
  std::string report;
  int hold_ms = 0;
  bool has_panel = false;
  bool has_audio = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto take = [&](const char* name, std::string& out) -> bool {
      if (arg == name && i + 1 < argc) {
        out = argv[++i];
        return true;
      }
      const std::string prefix = std::string(name) + "=";
      if (arg.rfind(prefix, 0) == 0) {
        out = std::string(arg.substr(prefix.size()));
        return true;
      }
      return false;
    };
    if (take("--session", session_dir) || take("--report", report)) {
      continue;
    }
    if (take("--panel-socket", panel)) {
      has_panel = true;
      continue;
    }
    if (take("--audio-socket", audio)) {
      has_audio = true;
      continue;
    }
    std::string hold_text;
    if (take("--hold-ms", hold_text)) {
      hold_ms = std::atoi(hold_text.c_str());
      continue;
    }
    std::fprintf(stderr, "cider_session_test: unknown device-plan option %s\n",
                 argv[i]);
    return kExitUsage;
  }
  if (session_dir.empty()) {
    std::fprintf(stderr, "cider_session_test: device-plan requires --session DIR\n");
    return kExitUsage;
  }
  cider::session::Session session;
  std::string error;
  auto status = cider::session::open_session(session_dir, session, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("device-plan open failed (") +
                cider::session::status_name(status) + "): " + error);
  }
  cider::session::DeviceLinks links;
  status = cider::session::resolve_device_links(
      session, has_panel ? &panel : nullptr, has_audio ? &audio : nullptr, links, error);
  if (status != cider::session::Status::ok) {
    return fail(std::string("device-plan failed (") + cider::session::status_name(status) +
                "): " + error);
  }
  const std::string line = "tcp_port=" + std::to_string(links.tcp_port) +
                           " panel_socket=" + links.panel_socket +
                           " audio_socket=" + links.audio_socket + "\n";
  if (!write_report(report, line)) {
    return fail("cannot write report");
  }
  sleep_ms(hold_ms);
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fputs(kUsage, stderr);
    return kExitUsage;
  }
  const std::string_view command(argv[1]);
  if (command == "--help" || command == "-h" || command == "help") {
    std::fputs(kUsage, stdout);
    return 0;
  }
  if (command == "--self-test") {
    return cider_session_self_test();
  }
  if (command == "create") {
    return cmd_create(argc - 1, argv + 1);
  }
  if (command == "inspect") {
    return cmd_inspect(argc - 1, argv + 1);
  }
  if (command == "destroy") {
    return cmd_destroy(argc - 1, argv + 1);
  }
  if (command == "cleanup") {
    return cmd_cleanup(argc - 1, argv + 1);
  }
  if (command == "hold") {
    return cmd_hold(argc - 1, argv + 1);
  }
  if (command == "run") {
    return cmd_run(argc - 1, argv + 1);
  }
  if (command == "device-plan") {
    return cmd_device_plan(argc - 1, argv + 1);
  }
  std::fprintf(stderr, "cider_session_test: unknown command %s\n", argv[1]);
  std::fputs(kUsage, stderr);
  return kExitUsage;
}
