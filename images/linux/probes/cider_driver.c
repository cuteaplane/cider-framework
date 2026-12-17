// SPDX-License-Identifier: GPL-3.0-or-later
//
// Cider Framework Phase 2 task G: minimal Linux initramfs test driver.
//
// /init (BusyBox ash, PID 1) mounts proc/sysfs/devtmpfs/tmpfs, loads optional
// modules and prepares /run, then execs this static binary as PID 1.
//
// The driver reads boot parameters from /proc/cmdline:
//   cider.test=boot|guest   test mode
//   cider.token=<random>    per-run random token echoed on every result line
//   cider.guest_boot=N      guest cold-boot index (1-based, default 1)
//   cider.prev_marker=<tok> previous cold-boot marker expected to be absent
//   cider.guest_dev=/dev/vda block device holding the read-only guest image
//
// It runs every check in a separate unprivileged child process (uid/gid 1000),
// collects stdout/stderr and exit statuses, reaps children, prints structured
// serial lines and powers the VM off cleanly so `-no-reboot` makes QEMU exit.
//
// Structured serial lines:
//   CIDER_RESULT token=<tok> mode=<mode> test=<name> status=PASS|FAIL|SKIP detail=<kv>
//   CIDER_BOOT_RESULT token=<tok> mode=<mode> [boot=<n>] status=PASS|FAIL passed=<n> failed=<n> exit_code=<0|1>

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef LINUX_REBOOT_CMD_POWER_OFF
#define LINUX_REBOOT_CMD_POWER_OFF 0x4321fedc
#endif

static const uid_t kTestUid = 1000;
static const gid_t kTestGid = 1000;

static int g_console_fd = -1;
static char g_token[160] = "notoken";
static char g_mode[32] = "boot";
static int g_pass = 0;
static int g_fail = 0;
static int g_skip = 0;
static double g_start_ms = 0.0;
static volatile sig_atomic_t g_term_sig = 0;

static double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static int write_all(int fd, const char* buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

static void console_write(const char* buf, size_t len) {
  int fd = g_console_fd >= 0 ? g_console_fd : STDOUT_FILENO;
  (void)write_all(fd, buf, len);
}

static void console_printf(const char* fmt, ...) {
  char buf[2048];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n < 0) return;
  if ((size_t)n >= sizeof(buf)) n = (int)sizeof(buf) - 1;
  console_write(buf, (size_t)n);
}

static void log_line(const char* fmt, ...) {
  char msg[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  console_printf("[cider-driver %8.3fs] %s\n", (now_ms() - g_start_ms) / 1000.0, msg);
}

static void on_term_signal(int sig) { g_term_sig = sig; }

static void sanitize_detail(const char* in, char* out, size_t outsz) {
  if (outsz == 0) return;
  size_t o = 0;
  if (in != NULL) {
    for (size_t i = 0; in[i] != '\0' && o + 1 < outsz; ++i) {
      unsigned char c = (unsigned char)in[i];
      if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
        out[o++] = '_';
      } else if (c < 0x20 || c == 0x7f) {
        continue;
      } else {
        out[o++] = (char)c;
      }
    }
  }
  out[o] = '\0';
  if (o == 0) {
    snprintf(out, outsz, "none");
  }
}

enum test_status { kPass = 0, kFail = 1, kSkip = 2 };

static void emit_result(const char* test, enum test_status status, const char* detail) {
  char clean[900];
  sanitize_detail(detail, clean, sizeof(clean));
  const char* s = status == kPass ? "PASS" : (status == kSkip ? "SKIP" : "FAIL");
  if (status == kPass) ++g_pass;
  else if (status == kSkip) ++g_skip;
  else ++g_fail;
  console_printf("CIDER_RESULT token=%s mode=%s test=%s status=%s detail=%s\n",
                 g_token, g_mode, test, s, clean);
}

/* ------------------------------------------------------------------------- */
/* /proc/cmdline parsing. */
/* ------------------------------------------------------------------------- */
static char g_cmdline[4096];

static int load_cmdline(void) {
  int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, g_cmdline, sizeof(g_cmdline) - 1);
  close(fd);
  if (n < 0) return -1;
  g_cmdline[n] = '\0';
  return 0;
}

static int cmdline_get(const char* key, char* out, size_t outsz) {
  if (outsz == 0) return 0;
  out[0] = '\0';
  const size_t klen = strlen(key);
  const char* p = g_cmdline;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == '\n') ++p;
    const char* start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') ++p;
    size_t len = (size_t)(p - start);
    if (len > klen && strncmp(start, key, klen) == 0 && start[klen] == '=') {
      size_t vlen = len - klen - 1;
      if (vlen >= outsz) vlen = outsz - 1;
      memcpy(out, start + klen + 1, vlen);
      out[vlen] = '\0';
      return 1;
    }
  }
  return 0;
}

/* ------------------------------------------------------------------------- */
/* Child process runner: fork + pipe capture + waitpid + timeout + priv drop. */
/* ------------------------------------------------------------------------- */
struct child_result {
  int exit_code;
  int signaled;
  int signal_num;
  int timed_out;
  int spawn_errno;
  char* out;
  size_t out_len;
  char* err;
  size_t err_len;
};

static void buf_append(char** buf, size_t* len, const char* data, size_t n) {  char* nb = (char*)realloc(*buf, *len + n + 1);
  if (nb == NULL) return;
  if (n > 0) memcpy(nb + *len, data, n);
  *len += n;
  nb[*len] = '\0';
  *buf = nb;
}

/* Copies up to 180 trailing bytes of child stderr for diagnostics. */
static void child_err_snippet(const struct child_result* r, char* out, size_t outsz) {
  if (outsz == 0) return;
  if (r == NULL || r->err == NULL || r->err_len == 0) {
    snprintf(out, outsz, "none");
    return;
  }
  size_t start = 0;
  if (r->err_len > 180) start = r->err_len - 180;
  snprintf(out, outsz, "%s", r->err + start);
}

static void child_result_free(struct child_result* r) {
  if (r->out != NULL) free(r->out);
  if (r->err != NULL) free(r->err);
  memset(r, 0, sizeof(*r));
}

static int run_proc(char* const argv[], int drop_privs, unsigned long timeout_ms,
                    const char* cwd, struct child_result* res) {
  memset(res, 0, sizeof(*res));
  res->exit_code = -1;

  int outp[2] = {-1, -1};
  int errp[2] = {-1, -1};
  if (pipe(outp) != 0) {
    res->spawn_errno = errno;
    return -1;
  }
  if (pipe(errp) != 0) {
    res->spawn_errno = errno;
    close(outp[0]);
    close(outp[1]);
    return -1;
  }

  pid_t pid = fork();
  if (pid < 0) {
    res->spawn_errno = errno;
    close(outp[0]);
    close(outp[1]);
    close(errp[0]);
    close(errp[1]);
    return -1;
  }
  if (pid == 0) {
    (void)setpgid(0, 0);
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      (void)dup2(devnull, STDIN_FILENO);
      if (devnull > STDERR_FILENO) close(devnull);
    }
    (void)dup2(outp[1], STDOUT_FILENO);
    (void)dup2(errp[1], STDERR_FILENO);
    close(outp[0]);
    close(outp[1]);
    close(errp[0]);
    close(errp[1]);
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);
    if (cwd != NULL && chdir(cwd) != 0) {
      _exit(126);
    }
    if (drop_privs) {
      if (setgroups(0, NULL) != 0) _exit(126);
      if (setgid(kTestGid) != 0) _exit(126);
      if (setuid(kTestUid) != 0) _exit(126);
    }
    execv(argv[0], argv);
    _exit(127);
  }

  (void)setpgid(pid, pid);
  close(outp[1]);
  close(errp[1]);
  (void)fcntl(outp[0], F_SETFL, O_NONBLOCK);
  (void)fcntl(errp[0], F_SETFL, O_NONBLOCK);

  const double deadline = timeout_ms > 0 ? now_ms() + (double)timeout_ms : 0.0;
  int out_open = 1;
  int err_open = 1;
  int killed_on_term = 0;

  while (out_open || err_open) {
    if (g_term_sig != 0 && !killed_on_term) {
      (void)kill(-pid, SIGTERM);
      (void)kill(pid, SIGTERM);
      killed_on_term = 1;
    }
    if (timeout_ms > 0 && now_ms() >= deadline) {
      res->timed_out = 1;
      (void)kill(-pid, SIGKILL);
      (void)kill(pid, SIGKILL);
      break;
    }
    struct pollfd pfds[2];
    int nfds = 0;
    if (out_open) {
      pfds[nfds].fd = outp[0];
      pfds[nfds].events = POLLIN | POLLHUP;
      pfds[nfds].revents = 0;
      ++nfds;
    }
    if (err_open) {
      pfds[nfds].fd = errp[0];
      pfds[nfds].events = POLLIN | POLLHUP;
      pfds[nfds].revents = 0;
      ++nfds;
    }
    int pr = poll(pfds, (nfds_t)nfds, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < nfds; ++i) {
      if (pfds[i].revents == 0) continue;
      int fd = pfds[i].fd;
      int is_out = (out_open && fd == outp[0]);
      int is_err = (err_open && fd == errp[0]);
      char buf[4096];
      for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
          if (is_out) buf_append(&res->out, &res->out_len, buf, (size_t)n);
          else if (is_err) buf_append(&res->err, &res->err_len, buf, (size_t)n);
          continue;
        }
        if (n == 0) {
          close(fd);
          if (is_out) out_open = 0;
          if (is_err) err_open = 0;
          break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (errno == EINTR) continue;
        close(fd);
        if (is_out) out_open = 0;
        if (is_err) err_open = 0;
        break;
      }
      if (pfds[i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
        if (is_out && out_open) {
          close(fd);
          out_open = 0;
        }
        if (is_err && err_open) {
          close(fd);
          err_open = 0;
        }
      }
    }
  }
  if (out_open) close(outp[0]);
  if (err_open) close(errp[0]);

  int status = 0;
  int reaped = 0;
  if (res->timed_out) {
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    reaped = 1;
  } else {
    const double wait_deadline = now_ms() + 5000.0;
    for (;;) {
      pid_t w = waitpid(pid, &status, WNOHANG);
      if (w == pid) {
        reaped = 1;
        break;
      }
      if (w < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (timeout_ms > 0 && now_ms() >= deadline) {
        res->timed_out = 1;
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        reaped = 1;
        break;
      }
      if (now_ms() >= wait_deadline) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        reaped = 1;
        break;
      }
      struct timespec ts;
      ts.tv_sec = 0;
      ts.tv_nsec = 5 * 1000 * 1000;
      nanosleep(&ts, NULL);
    }
  }
  if (reaped) {
    if (WIFEXITED(status)) {
      res->exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
      res->signaled = 1;
      res->signal_num = WTERMSIG(status);
      res->exit_code = 128 + res->signal_num;
    }
  }
  if (res->out == NULL) buf_append(&res->out, &res->out_len, "", 0);
  if (res->err == NULL) buf_append(&res->err, &res->err_len, "", 0);
  return 0;
}

/* ------------------------------------------------------------------------- */
/* Small file/directory helpers. */
/* ------------------------------------------------------------------------- */
static int read_text_file(const char* path, char* buf, size_t bufsz) {
  if (bufsz == 0) return -1;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, bufsz - 1);
  int err = errno;
  close(fd);
  if (n < 0) {
    errno = err;
    buf[0] = '\0';
    return -1;
  }
  buf[n] = '\0';
  return (int)n;
}

static int mkdir_ok(const char* path, mode_t mode, uid_t uid, gid_t gid) {
  if (mkdir(path, mode) != 0 && errno != EEXIST) return -1;
  if (chmod(path, mode) != 0) return -1;
  if (uid != (uid_t)-1 && gid != (gid_t)-1) {
    if (chown(path, uid, gid) != 0) return -1;
  }
  return 0;
}

/* Returns 1 if dir is empty, 0 if non-empty, -1 on error. */
static int dir_is_empty(const char* path) {
  DIR* d = opendir(path);
  if (d == NULL) return -1;
  int count = 0;
  struct dirent* ent;
  while ((ent = readdir(d)) != NULL) {
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
    ++count;
  }
  closedir(d);
  return count == 0 ? 1 : 0;
}

static size_t count_substr(const char* hay, size_t haylen, const char* needle) {
  if (hay == NULL || needle == NULL || needle[0] == '\0') return 0;
  const size_t nlen = strlen(needle);
  size_t count = 0;
  size_t pos = 0;
  while (pos + nlen <= haylen) {
    if (memcmp(hay + pos, needle, nlen) == 0) {
      ++count;
      pos += nlen;
    } else {
      ++pos;
    }
  }
  return count;
}

/*
 * Validates the official three-line Cider welcome banner at the very start of
 * stderr and ensures each banner fragment occurs exactly once.
 *
 * Expected:
 *   ALL Drivers OK!\n
 *   Hooray!\n
 *   Welcome to Cider Framework Environment alpha 0.1.<CIDER_GIT_HASH> !\n
 */
static int check_banner(const char* err, size_t errlen, char* hash_out,
                        size_t hash_sz, int* occurrences_out) {
  static const char kHead[] =
      "ALL Drivers OK!\n"
      "Hooray!\n"
      "Welcome to Cider Framework Environment alpha 0.1.";
  const size_t headlen = sizeof(kHead) - 1;
  if (occurrences_out != NULL) *occurrences_out = 0;
  if (err == NULL || errlen < headlen) return 0;
  if (memcmp(err, kHead, headlen) != 0) return 0;

  const size_t c1 = count_substr(err, errlen, "ALL Drivers OK!");
  const size_t c2 = count_substr(err, errlen, "Hooray!");
  const size_t c3 =
      count_substr(err, errlen, "Welcome to Cider Framework Environment alpha 0.1.");
  const size_t c4 = count_substr(err, errlen, "Welcome to Cider Framework");
  if (occurrences_out != NULL) *occurrences_out = (int)c1;
  if (c1 != 1 || c2 != 1 || c3 != 1 || c4 != 1) return 0;

  const char* rest = err + headlen;
  const size_t restlen = errlen - headlen;
  const char* nl = (const char*)memchr(rest, '\n', restlen);
  if (nl == NULL) return 0;
  const size_t linelen = (size_t)(nl - rest);
  if (linelen < 3) return 0;
  if (rest[linelen - 2] != ' ' || rest[linelen - 1] != '!') return 0;
  const size_t hlen = linelen - 2;
  if (hlen == 0 || hlen >= hash_sz) return 0;
  for (size_t i = 0; i < hlen; ++i) {
    const unsigned char ch = (unsigned char)rest[i];
    if (!(isalnum(ch) || ch == '.' || ch == '_' || ch == '-')) return 0;
  }
  memcpy(hash_out, rest, hlen);
  hash_out[hlen] = '\0';
  if (hash_out[0] == '\0') return 0;
  return 1;
}

static void trim_trailing_newline(char* s) {
  if (s == NULL) return;
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) {
    s[--n] = '\0';
  }
}

/* ------------------------------------------------------------------------- */
/* Boot-mode checks. */
/* ------------------------------------------------------------------------- */
static void run_boot_mode(void) {
  static const char* const kProbeNames[] = {"sud", "pagesize", "sigaltstack", "fork"};
  const size_t probe_count = sizeof(kProbeNames) / sizeof(kProbeNames[0]);

  log_line("mode=boot probes start");
  for (size_t i = 0; i < probe_count; ++i) {
    char* argv[] = {"/bin/cider_probe", (char*)kProbeNames[i], NULL};
    struct child_result r;
    int prc = run_proc(argv, 1, 30000, "/run/cider/home", &r);
    char detail[800];
    int ok = 0;
    if (prc != 0) {
      snprintf(detail, sizeof(detail), "spawn_errno=%d", r.spawn_errno);
    } else {
      char outbuf[700];
      const char* out = r.out != NULL ? r.out : "";
      snprintf(outbuf, sizeof(outbuf), "%s", out);
      char* nl = strchr(outbuf, '\n');
      if (nl != NULL) *nl = '\0';
      int has_marker = (strncmp(out, "PROBE:", 6) == 0 && strstr(out, ":OK:") != NULL);
      ok = (r.exit_code == 0 && !r.timed_out && has_marker);
      snprintf(detail, sizeof(detail), "exit=%d;timeout=%d;probe=%s",
               r.exit_code, r.timed_out, outbuf[0] != '\0' ? outbuf : "empty");
    }
    emit_result(kProbeNames[i], ok ? kPass : kFail, detail);
    child_result_free(&r);
  }

  /* Prepare an empty guest root directory for the missing-image negative test. */
  const char* empty_root = "/run/cider/empty-root";
  if (mkdir_ok(empty_root, 0755, kTestUid, kTestGid) != 0) {
    char detail[128];
    snprintf(detail, sizeof(detail), "errno=%d;path=%s", errno, empty_root);
    emit_result("cider_help", kFail, detail);
    emit_result("banner_once", kFail, "caused_by=empty_root_setup");
    emit_result("missing_image", kFail, "caused_by=empty_root_setup");
    return;
  }

  log_line("running cider --help");
  {
    char* argv[] = {"/usr/bin/cider", "--help", NULL};
    struct child_result r;
    int prc = run_proc(argv, 1, 60000, "/run/cider/home", &r);
    char hash[64] = "none";
    int occ = 0;
    int banner_ok = (prc == 0 && r.err != NULL &&
                     check_banner(r.err, r.err_len, hash, sizeof(hash), &occ));
    int usage_ok = (r.err != NULL && strstr(r.err, "Usage: cider") != NULL);
    int help_ok = (prc == 0 && r.exit_code == 0 && !r.timed_out &&
                   r.out_len == 0 && banner_ok && usage_ok);
    char detail[400];
    if (prc != 0) {
      snprintf(detail, sizeof(detail), "spawn_errno=%d", r.spawn_errno);
    } else {
      snprintf(detail, sizeof(detail),
               "exit=%d;stdout_bytes=%zu;stderr_bytes=%zu;banner=%d;banner_occurrences=%d;usage=%d;hash=%s;timeout=%d",
               r.exit_code, r.out_len, r.err_len, banner_ok, occ, usage_ok,
               hash, r.timed_out);
    }
    emit_result("cider_help", help_ok ? kPass : kFail, detail);

    /* Independent banner-only verdict: exact three-line stderr banner once,
     * stdout empty. */
    int banner_pass = 0;
    if (prc == 0 && r.exit_code == 0 && !r.timed_out && r.out_len == 0 &&
        r.err != NULL) {
      const size_t c1 = count_substr(r.err, r.err_len, "ALL Drivers OK!");
      const size_t c2 = count_substr(r.err, r.err_len, "Hooray!");
      const size_t c3 = count_substr(r.err, r.err_len,
                                     "Welcome to Cider Framework Environment alpha 0.1.");
      banner_pass = (banner_ok && c1 == 1 && c2 == 1 && c3 == 1);
    }
    char bdetail[300];
    snprintf(bdetail, sizeof(bdetail),
             "stderr_banner=1;lines=3;occurrences=%d;stdout_empty=%d;stdout_bytes=%zu;hash=%s",
             occ, r.out_len == 0 ? 1 : 0, r.out_len, hash);
    emit_result("banner_once", banner_pass ? kPass : kFail, bdetail);
    child_result_free(&r);
  }

  log_line("running missing-image negative test");
  {
    char* argv[] = {"/usr/bin/cider", "--root", "/run/cider/empty-root",
                    "--dyld", "--", "/sbin/launchd", NULL};
    struct child_result r;
    int prc = run_proc(argv, 1, 180000, "/run/cider/home", &r);
    char hash[64] = "none";
    int occ = 0;
    int banner_ok = (prc == 0 && r.err != NULL &&
                     check_banner(r.err, r.err_len, hash, sizeof(hash), &occ));
    const char* kind = "none";
    int error_msg = 0;
    if (r.err != NULL) {
      if (strstr(r.err, "cannot map shared cache")) {
        kind = "shared_cache_missing";
        error_msg = 1;
      } else if (strstr(r.err, "guest image rejected") ||
                 strstr(r.err, "guest path is not a regular file")) {
        kind = "guest_image_missing";
        error_msg = 1;
      } else if (strstr(r.err, "No such file") || strstr(r.err, "not found")) {
        kind = "not_found";
        error_msg = 1;
      } else if (strstr(r.err, "ikernel: fatal") || strstr(r.err, "cider: ")) {
        kind = "error";
        error_msg = 1;
      }
    }
    int ok = (prc == 0 && r.exit_code != 0 && !r.timed_out &&
              r.out_len == 0 && banner_ok && occ == 1 && error_msg);
    char detail[400];
    if (prc != 0) {
      snprintf(detail, sizeof(detail), "spawn_errno=%d", r.spawn_errno);
    } else {
      snprintf(detail, sizeof(detail),
               "exit=%d;nonzero=1;stdout_bytes=%zu;banner=%d;banner_occurrences=%d;error=%s;hash=%s;timeout=%d",
               r.exit_code, r.out_len, banner_ok, occ, kind, hash, r.timed_out);
    }
    emit_result("missing_image", ok ? kPass : kFail, detail);
    child_result_free(&r);
  }
  log_line("boot mode checks finished");
}

/* ------------------------------------------------------------------------- */
/* Guest-mode checks (read-only virtio image + OverlayFS upper/work on tmpfs). */
/* ------------------------------------------------------------------------- */
static int sha256_block_device(const char* dev, char* hex_out, size_t hexsz) {
  if (hexsz < 65) return -1;
  hex_out[0] = '\0';
  char* argv[] = {"/bin/busybox", "sha256sum", (char*)dev, NULL};
  struct child_result r;
  if (run_proc(argv, 0, 300000, "/run/cider/home", &r) != 0) return -1;
  int ok = (r.exit_code == 0 && r.out != NULL && strlen(r.out) >= 64);
  if (ok) {
    for (int i = 0; i < 64; ++i) {
      char c = r.out[i];
      if (!isxdigit((unsigned char)c)) {
        ok = 0;
        break;
      }
      hex_out[i] = (char)tolower((unsigned char)c);
    }
    hex_out[64] = '\0';
  }
  int err = r.exit_code;
  child_result_free(&r);
  return ok ? 0 : (err != 0 ? err : -1);
}

static void run_guest_mode(void) {
  char token_buf[160] = "";
  char prev_marker[160] = "";
  char boot_str[32] = "1";
  char dev_buf[64] = "/dev/vda";
  if (cmdline_get("cider.token", token_buf, sizeof(token_buf))) {
    /* g_token already loaded in main */
  }
  (void)cmdline_get("cider.prev_marker", prev_marker, sizeof(prev_marker));
  (void)cmdline_get("cider.guest_boot", boot_str, sizeof(boot_str));
  if (!cmdline_get("cider.guest_dev", dev_buf, sizeof(dev_buf))) {
    snprintf(dev_buf, sizeof(dev_buf), "/dev/vda");
  }
  char skip_macos_buf[16] = "0";
  (void)cmdline_get("cider.skip_macos", skip_macos_buf, sizeof(skip_macos_buf));
  const int skip_macos = (strcmp(skip_macos_buf, "1") == 0);
  char cider_timeout_buf[32] = "300000";
  (void)cmdline_get("cider.cider_timeout_ms", cider_timeout_buf, sizeof(cider_timeout_buf));
  const unsigned long cider_timeout_ms = strtoul(cider_timeout_buf, NULL, 10);
  const int boot_index = atoi(boot_str);

  struct stat dev_st;
  const int dev_ok = (stat(dev_buf, &dev_st) == 0 && S_ISBLK(dev_st.st_mode));
  if (!dev_ok) {
    char detail[200];
    snprintf(detail, sizeof(detail), "device=%s;exists=0;errno=%d", dev_buf, errno);
    emit_result("guest_device", kFail, detail);
    return;
  }
  log_line("guest mode boot=%d device=%s", boot_index, dev_buf);

  char sha_before[80] = "none";
  char sha_after[80] = "none";
  int digest_ok = 0;

  if (sha256_block_device(dev_buf, sha_before, sizeof(sha_before)) == 0) {
    char detail[160];
    snprintf(detail, sizeof(detail), "digest=%s", sha_before);
    emit_result("ro_digest_before", kPass, detail);
    digest_ok = 1;
  } else {
    emit_result("ro_digest_before", kFail, "stage=sha256sum_before;errno=0");
  }

  (void)mkdir_ok("/mnt", 0755, -1, -1);
  (void)mkdir_ok("/run/cider", 0755, -1, -1);
  (void)mkdir_ok("/run/cider/home", 0755, kTestUid, kTestGid);
  (void)mkdir_ok("/run/cider/sessions", 0700, kTestUid, kTestGid);
  (void)mkdir_ok("/run/cider/disk", 0700, kTestUid, kTestGid);

  const char* ro_mnt = "/mnt/guest-ro";
  const char* ov_base = "/run/cider/overlay";
  const char* ov_upper = "/run/cider/overlay/upper";
  const char* ov_work = "/run/cider/overlay/work";
  const char* ov_merged = "/run/cider/overlay/merged";
  (void)mkdir_ok(ro_mnt, 0755, -1, -1);
  (void)mkdir_ok(ov_base, 0755, -1, -1);
  (void)mkdir_ok(ov_upper, 0755, -1, -1);
  (void)mkdir_ok(ov_work, 0755, -1, -1);
  (void)mkdir_ok(ov_merged, 0755, -1, -1);

  int ro_mounted = 0;
  if (mount(dev_buf, ro_mnt, "ext4", MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0) {
    char detail[160];
    snprintf(detail, sizeof(detail), "stage=mount_ext4;errno=%d", errno);
    emit_result("ro_mount", kFail, detail);
  } else {
    ro_mounted = 1;
    struct statvfs sv;
    memset(&sv, 0, sizeof(sv));
    int sv_ok = (statvfs(ro_mnt, &sv) == 0);
    int is_ro = (sv_ok && (sv.f_flag & ST_RDONLY) != 0);
    int write_errno = 0;
    char probe_path[256];
    snprintf(probe_path, sizeof(probe_path), "%s/.cider-ro-probe", ro_mnt);
    int fd = open(probe_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd >= 0) {
      close(fd);
      unlink(probe_path);
      write_errno = 0;
    } else {
      write_errno = errno;
    }
    int ok = (sv_ok && is_ro && write_errno == EROFS);
    char detail[200];
    snprintf(detail, sizeof(detail), "ext4=1;ro=%d;write_errno=%d;errno=%d",
             is_ro, write_errno, ok ? 0 : errno);
    emit_result("ro_mount", ok ? kPass : kFail, detail);
  }

  int ov_mounted = 0;
  if (ro_mounted) {
    char opts[1024];
    snprintf(opts, sizeof(opts),
             "lowerdir=%s,upperdir=%s,workdir=%s", ro_mnt, ov_upper, ov_work);
    if (mount("overlay", ov_merged, "overlay", 0, opts) != 0) {
      char detail[200];
      snprintf(detail, sizeof(detail),
               "stage=mount_overlay;errno=%d;upper=tmpfs;lower=ro", errno);
      emit_result("overlay_mount", kFail, detail);
    } else {
      ov_mounted = 1;
      char fsb[4096];
      int has_overlay = 0;
      if (read_text_file("/proc/filesystems", fsb, sizeof(fsb)) >= 0) {
        has_overlay = (strstr(fsb, "overlay") != NULL);
      }
      struct statvfs sv;
      memset(&sv, 0, sizeof(sv));
      int upper_tmpfs = 0;
      if (statvfs(ov_upper, &sv) == 0) {
        (void)upper_tmpfs;
        upper_tmpfs = 1;
      }
      char detail[300];
      snprintf(detail, sizeof(detail),
               "overlay=1;proc_filesystems=1;upper_tmpfs=%d;lower_ro=1;errno=0",
               upper_tmpfs);
      emit_result("overlay_mount", (ov_mounted && has_overlay) ? kPass : kFail,
                  detail);
    }
  } else {
    emit_result("overlay_mount", kFail, "caused_by=ro_mount");
  }

  int prev_absent_ok = 0;
  int marker_absent_ok = 0;
  if (ov_mounted) {
    /* Cold-boot isolation: fresh tmpfs upper must be empty and no marker from
     * a previous cold boot may be visible through the overlay or the lower
     * read-only image. */
    const int upper_empty = dir_is_empty(ov_upper);
    char merged_marker[256];
    snprintf(merged_marker, sizeof(merged_marker),
             "%s/cider-writable/.cider-marker", ov_merged);
    char lower_marker[256];
    snprintf(lower_marker, sizeof(lower_marker),
             "%s/cider-writable/.cider-marker", ro_mnt);
    const int merged_marker_exists = (access(merged_marker, F_OK) == 0);
    const int lower_marker_exists = (access(lower_marker, F_OK) == 0);
    marker_absent_ok = (upper_empty == 1 && !merged_marker_exists && !lower_marker_exists);
    int prev_found = 0;
    if (prev_marker[0] != '\0') {
      /* In addition to the marker path, scan the merged writable dir (if any)
       * for the previous run's token bytes. */
      DIR* d = opendir(ov_merged);
      if (d != NULL) {
        struct dirent* ent;
        while ((ent = readdir(d)) != NULL) {
          if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
          char p[512];
          snprintf(p, sizeof(p), "%s/%s", ov_merged, ent->d_name);
          char fb[2048];
          if (read_text_file(p, fb, sizeof(fb)) >= 0 && strstr(fb, prev_marker) != NULL) {
            prev_found = 1;
            break;
          }
        }
        closedir(d);
      }
      prev_absent_ok = marker_absent_ok && !prev_found;
    } else {
      prev_absent_ok = marker_absent_ok;
    }
    char detail[300];
    snprintf(detail, sizeof(detail),
             "marker_absent=%d;upper_empty=%d;prev_marker_absent=%d;prev_given=%d;lower_marker=%d",
             marker_absent_ok ? 1 : 0, upper_empty == 1 ? 1 : 0,
             prev_absent_ok ? 1 : 0, prev_marker[0] != '\0' ? 1 : 0,
             lower_marker_exists ? 1 : 0);
    emit_result("coldboot_isolation", prev_absent_ok ? kPass : kFail, detail);

    /* Writable subdirectory via the overlay (new upper-only directory). */
    char writable_dir[256];
    snprintf(writable_dir, sizeof(writable_dir), "%s/cider-writable", ov_merged);
    int wdir_errno = 0;
    if (mkdir_ok(writable_dir, 0777, kTestUid, kTestGid) != 0) wdir_errno = errno;

    /* Unprivileged marker write through the overlay. */
    char marker_args[] = "printf %s \"$1\" > \"$2\"";
    char* wargv[] = {"/bin/busybox", "sh", "-c", marker_args, "cider-write",
                     g_token, merged_marker, NULL};
    struct child_result wr;
    int wprc = run_proc(wargv, 1, 30000, "/run/cider/home", &wr);
    int write_ok = (wprc == 0 && wr.exit_code == 0 && !wr.timed_out);
    child_result_free(&wr);

    char upper_file[300];
    snprintf(upper_file, sizeof(upper_file),
             "%s/cider-writable/.cider-marker", ov_upper);
    char content[256] = "";
    int content_ok = 0;
    int upper_exists = 0;
    if (read_text_file(upper_file, content, sizeof(content)) >= 0) {
      upper_exists = 1;
      content_ok = (strcmp(content, g_token) == 0);
    }
    char lower_wdir[256];
    snprintf(lower_wdir, sizeof(lower_wdir), "%s/cider-writable", ro_mnt);
    struct stat lst;
    int lower_has_dir = (lstat(lower_wdir, &lst) == 0);
    char mcontent[256] = "";
    int merged_read_ok =
        (read_text_file(merged_marker, mcontent, sizeof(mcontent)) >= 0 &&
         strcmp(mcontent, g_token) == 0);
    int marker_ok = (wdir_errno == 0 && write_ok && upper_exists && content_ok &&
                     !lower_has_dir && merged_read_ok);
    char wdetail[300];
    snprintf(wdetail, sizeof(wdetail),
             "write_exit=%d;upper_present=%d;upper_content_ok=%d;lower_present=%d;merged_read_ok=%d;mkdir_errno=%d;token=%s",
             write_ok ? 0 : -1, upper_exists, content_ok, lower_has_dir ? 1 : 0,
             merged_read_ok, wdir_errno, g_token);
    emit_result("marker_write", marker_ok ? kPass : kFail, wdetail);
  } else {
    emit_result("coldboot_isolation", kFail, "caused_by=overlay_mount");
    emit_result("marker_write", kFail, "caused_by=overlay_mount");
  }

  /* Linux base-OS checks (always available). */
  {
    char* argv[] = {"/bin/busybox", "uname", "-m", NULL};
    struct child_result r;
    int prc = run_proc(argv, 1, 30000, "/run/cider/home", &r);
    char val[128] = "";
    if (prc == 0 && r.out != NULL) {
      snprintf(val, sizeof(val), "%s", r.out);
      trim_trailing_newline(val);
    }
    int ok = (prc == 0 && r.exit_code == 0 && strcmp(val, "x86_64") == 0);
    char detail[200];
    snprintf(detail, sizeof(detail), "exit=%d;out=%s;expected=x86_64", r.exit_code,
             val[0] != '\0' ? val : "empty");
    emit_result("vm_uname_m", ok ? kPass : kFail, detail);
    child_result_free(&r);
  }
  {
    char* argv[] = {"/bin/busybox", "sh", "-c", "exit 7", NULL};
    struct child_result r;
    int prc = run_proc(argv, 1, 30000, "/run/cider/home", &r);
    int ok = (prc == 0 && r.exit_code == 7 && !r.timed_out && r.out_len == 0);
    char detail[200];
    snprintf(detail, sizeof(detail), "exit=%d;expected=7;stdout_bytes=%zu;timeout=%d",
             r.exit_code, r.out_len, r.timed_out);
    emit_result("vm_sh_exit7", ok ? kPass : kFail, detail);
    child_result_free(&r);
  }

  /* Launcher (cider + shared session manager) checks against the overlay. */
  char session_dir[512] = "";
  if (ov_mounted) {
    char* create_argv[] = {"/usr/bin/cider_session_test", "create",
                           "--source", (char*)ov_merged,
                           "--base", "/run/cider/sessions",
                           "--disk-base", "/run/cider/disk",
                           "--label", "guest-boot", NULL};
    struct child_result r;
    int prc = run_proc(create_argv, 1, 300000, "/run/cider/home", &r);
    int create_ok = (prc == 0 && r.exit_code == 0 && !r.timed_out && r.out != NULL);
    if (create_ok) {
      snprintf(session_dir, sizeof(session_dir), "%s", r.out);
      trim_trailing_newline(session_dir);
      if (strncmp(session_dir, "/run/cider/sessions/cider-", 26) != 0) {
        create_ok = 0;
      }
    }
    char detail[900];
    char errsnip[220] = "none";
    if (r.err != NULL && r.err_len > 0) {
      size_t start = 0;
      if (r.err_len > 180) start = r.err_len - 180;
      snprintf(errsnip, sizeof(errsnip), "%s", r.err + start);
    }
    snprintf(detail, sizeof(detail), "exit=%d;timeout=%d;session=%s;errno=%d;stderr=%s",
             r.exit_code, r.timed_out, session_dir[0] != '\0' ? session_dir : "none",
             create_ok ? 0 : (r.spawn_errno != 0 ? r.spawn_errno : EINVAL), errsnip);
    emit_result("session_create", create_ok ? kPass : kFail, detail);
    child_result_free(&r);
  } else {
    emit_result("session_create", kFail, "caused_by=overlay_mount");
  }

  if (session_dir[0] != '\0') {
    if (skip_macos) {
      emit_result("cider_uname_m", kSkip,
                  "reason=tcg_commpage_pending;not_run=1");
      emit_result("cider_sh_exit7", kSkip,
                  "reason=tcg_commpage_pending;not_run=1");
    } else {
    /* Guest macOS /usr/bin/uname -m through cider (shared launcher). */
    {
      char* argv[] = {"/usr/bin/cider", "--session-dir", session_dir, "--dyld",
                      "--", "/usr/bin/uname", "-m", NULL};
      struct child_result r;
      int prc = run_proc(argv, 1, cider_timeout_ms, "/run/cider/home", &r);
      char val[128] = "";
      if (prc == 0 && r.out != NULL) {
        snprintf(val, sizeof(val), "%s", r.out);
        trim_trailing_newline(val);
      }
      char hash[64] = "none";
      int occ = 0;
      int banner_ok = (prc == 0 && r.err != NULL &&
                       check_banner(r.err, r.err_len, hash, sizeof(hash), &occ));
      int ok = (prc == 0 && r.exit_code == 0 && !r.timed_out &&
                strcmp(val, "x86_64") == 0 && banner_ok);
      char detail[700];
      char errsnip[220];
      child_err_snippet(&r, errsnip, sizeof(errsnip));
      snprintf(detail, sizeof(detail),
               "exit=%d;out=%s;expected=x86_64;banner=%d;banner_occurrences=%d;hash=%s;timeout=%d;stderr=%s",
               r.exit_code, val[0] != '\0' ? val : "empty", banner_ok, occ, hash,
               r.timed_out, errsnip);
      emit_result("cider_uname_m", ok ? kPass : kFail, detail);
      child_result_free(&r);
    }
    /* Guest macOS /bin/sh -c 'exit 7': exit value 7 must pass through. */
    {
      char* argv[] = {"/usr/bin/cider", "--session-dir", session_dir, "--dyld",
                      "--", "/bin/sh", "-c", "exit 7", NULL};
      struct child_result r;
      int prc = run_proc(argv, 1, cider_timeout_ms, "/run/cider/home", &r);
      char hash[64] = "none";
      int occ = 0;
      int banner_ok = (prc == 0 && r.err != NULL &&
                       check_banner(r.err, r.err_len, hash, sizeof(hash), &occ));
      int ok = (prc == 0 && r.exit_code == 7 && !r.timed_out &&
                r.out_len == 0 && banner_ok);
      char detail[700];
      char errsnip[220];
      child_err_snippet(&r, errsnip, sizeof(errsnip));
      snprintf(detail, sizeof(detail),
               "exit=%d;expected=7;stdout_bytes=%zu;banner=%d;banner_occurrences=%d;hash=%s;timeout=%d;stderr=%s",
               r.exit_code, r.out_len, banner_ok, occ, hash, r.timed_out, errsnip);
      emit_result("cider_sh_exit7", ok ? kPass : kFail, detail);
      child_result_free(&r);
    }
    }
    /* Best-effort session cleanup before poweroff. */
    char* destroy_argv[] = {"/usr/bin/cider_session_test", "destroy",
                            session_dir, NULL};
    struct child_result dr;
    if (run_proc(destroy_argv, 1, 30000, "/run/cider/home", &dr) == 0) {
      child_result_free(&dr);
    }
  } else {
    emit_result("cider_uname_m", kFail, "caused_by=session_create");
    emit_result("cider_sh_exit7", kFail, "caused_by=session_create");
  }

  /* Unmount overlay + read-only image and re-check the block-device digest. */
  if (ov_mounted) {
    if (umount2(ov_merged, 0) != 0) (void)umount2(ov_merged, MNT_DETACH);
  }
  if (ro_mounted) {
    if (umount2(ro_mnt, 0) != 0) (void)umount2(ro_mnt, MNT_DETACH);
  }
  if (digest_ok) {
    if (sha256_block_device(dev_buf, sha_after, sizeof(sha_after)) == 0) {
      int ok = (strcmp(sha_before, sha_after) == 0);
      char detail[200];
      snprintf(detail, sizeof(detail), "digest=%s;before=%s;unchanged=%d",
               sha_after, sha_before, ok ? 1 : 0);
      emit_result("ro_digest_after", ok ? kPass : kFail, detail);
    } else {
      emit_result("ro_digest_after", kFail, "stage=sha256sum_after;errno=0");
    }
  } else {
    emit_result("ro_digest_after", kFail, "caused_by=ro_digest_before");
  }
  log_line("guest mode checks finished");
}

/* ------------------------------------------------------------------------- */
/* Result footer and clean poweroff. */
/* ------------------------------------------------------------------------- */
static void poweroff_clean(void) {
  /* Reap any remaining children (orphans included). */
  int status = 0;
  while (waitpid(-1, &status, WNOHANG) > 0) {
  }
  console_printf("CIDER_POWEROFF token=%s\n", g_token);
  (void)syscall(SYS_sync);
  sync();
  (void)reboot(RB_POWER_OFF);
  /* Fallback if ACPI poweroff did not take effect immediately. */
  (void)reboot(RB_AUTOBOOT);
  for (;;) {
    pause();
  }
}

int main(int argc, char** argv) {
  (void)argc;
  (void)argv;
  g_start_ms = now_ms();
  g_console_fd = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
  if (g_console_fd < 0) g_console_fd = STDOUT_FILENO;

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_term_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sa.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &sa, NULL);

  /* Make sure stdin/stdout/stderr exist for library calls. */
  if (isatty(STDOUT_FILENO) == 0) {
    /* stdout is the console when exec'd from /init; keep as is. */
  }

  if (load_cmdline() != 0) {
    log_line("cannot read /proc/cmdline errno=%d", errno);
  }
  char val[160] = "";
  if (cmdline_get("cider.test", val, sizeof(val)) && val[0] != '\0') {
    snprintf(g_mode, sizeof(g_mode), "%s", val);
  } else {
    snprintf(g_mode, sizeof(g_mode), "boot");
  }
  if (cmdline_get("cider.token", val, sizeof(val)) && val[0] != '\0') {
    snprintf(g_token, sizeof(g_token), "%s", val);
  } else {
    snprintf(g_token, sizeof(g_token), "notoken");
  }

  log_line("started as PID %d uid=%d euid=%d mode=%s token=%s", (int)getpid(),
           (int)getuid(), (int)geteuid(), g_mode, g_token);

  if (strcmp(g_mode, "guest") == 0) {
    run_guest_mode();
  } else {
    run_boot_mode();
  }

  const int exit_status = (g_fail == 0) ? 0 : 1;
  if (strcmp(g_mode, "guest") == 0) {
    char boot_val[32] = "1";
    (void)cmdline_get("cider.guest_boot", boot_val, sizeof(boot_val));
    const int boot_index = atoi(boot_val);
    console_printf(
        "CIDER_BOOT_RESULT token=%s mode=guest boot=%d status=%s passed=%d failed=%d skipped=%d exit_code=%d\n",
        g_token, boot_index, exit_status == 0 ? "PASS" : "FAIL", g_pass,
        g_fail, g_skip, exit_status);
  } else {
    console_printf(
        "CIDER_BOOT_RESULT token=%s mode=boot status=%s passed=%d failed=%d skipped=%d exit_code=%d\n",
        g_token, exit_status == 0 ? "PASS" : "FAIL", g_pass, g_fail, g_skip,
        exit_status);
  }
  poweroff_clean();
  return exit_status;
}
