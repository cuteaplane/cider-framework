// SPDX-License-Identifier: GPL-3.0-or-later
//
// cider-session: opens a graphical user session in an Intel macOS guest root in
// place of Apple's loginwindow, which is stored encrypted (SG_PROTECTED_VERSION_1)
// and which Cider does not decrypt.
//
// Reference: the sequence and the private-interface usage follow the logic of
// m1ga/apfelkern guest/session/session.c (GPL-3.0) and its fwprep
// intel_session.go; this file is an independent Cider implementation of the part
// that the desktop needs, without clipboard or network bridging.
//
// launchd only lets its com.apple.loginwindow job turn a domain into a user's
// login, and WindowServer accepts the LaunchServices session check-in only from
// a program named loginwindow. So fwprep installs this program as
// .../loginwindow and points the com.apple.loginwindow job at it.
//
// Steps:
//   1. New audit session for the user with graphics/console access (not the
//      initial-session flag, so the Security framework does not treat it as
//      root's session).
//   2. load_launchd_jobs_at_loginwindow_prompt: launchd creates the LoginWindow
//      domain.
//   3. create_and_switch_to_per_session_launchd as the user: launchd turns that
//      domain into the user's login (gui/UID, Aqua) and loads its agents.
//   4. SLSSetLoginwindowConnection: WindowServer takes the caller's audit session.
//   5. SLSSetLoginName: WindowServer marks the session logged in.
//   6. Application check-in (_RegisterApplication of HIServices) as root: the
//      LaunchServices session of WindowServer's session comes from this check-in.
//   7. SLSPersistenceWillLaunchASNsWithCompletionHandler: releases talagentd's
//      wait for the list of applications to reopen (none here).
//   8. SecKeychainLogin: creates/unlocks the user's login keychain.
//   9. launchctl kickstart of the desktop agents (Dock, Finder, wallpaper) and
//      bringing the Finder to the front.
//  10. Stay alive as the session's owner; launchd restarts the job if it ends.
//
// No Apple header is used. The two launchd functions are private symbols of
// libSystem (liblaunch; prototypes as in Apple's published launchd-842
// liblaunch/bootstrap_priv.h and vproc_priv.h). The audit structure follows
// OpenBSM <bsm/audit.h> in Darwin's layout. The SkyLight functions are private
// symbols of SkyLight and take/give ints.
//
// WindowServer accepts a login program by two marks, which this program carries
// as loginwindow does: a section __CGPreLoginApp,__cgpreloginapp and the
// entitlement com.apple.private.SkyLight.loginwindow in its code signature
// (sign_entitlements.py).

typedef unsigned int u32;
typedef unsigned long u64;

struct passwd {
  char* pw_name;
  char* pw_passwd;
  u32 pw_uid;
  u32 pw_gid;
  long pw_change;
  char* pw_class;
  char* pw_gecos;
  char* pw_dir;
  char* pw_shell;
  long pw_expire;
};

// struct auditinfo_addr: 48 bytes in Darwin's layout.
struct audit_info {
  u32 auid;
  u32 mask_success;
  u32 mask_failure;
  u32 term_port;
  u32 term_type;
  u32 term_addr[4];
  int asid;
  u64 flags;
};

enum {
  kAssignAsid = -1,                // AU_ASSIGN_ASID
  kSessionGraphics = 0x10,         // AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS
  kSessionTTY = 0x20,              // AU_SESSION_FLAG_HAS_TTY
  kSessionConsole = 0x2000,        // AU_SESSION_FLAG_HAS_CONSOLE_ACCESS
  kSessionAuthenticated = 0x4000,  // AU_SESSION_FLAG_HAS_AUTHENTICATED
};

enum {
  kAuditIPv4 = 4,             // AU_IPv4
  kDesktopIconLevel = -2147483603,
  kAgentKickstartAttempts = 30,
};

extern struct passwd* getpwnam(const char*);
extern int setaudit_addr(const struct audit_info*, int);
extern int seteuid(u32);
extern int setreuid(u32 real, u32 effective);
extern int pause(void);
extern int dprintf(int, const char*, ...);
extern int* __error(void);
extern char* strerror(int);
extern unsigned sleep(unsigned);
extern int fork(void);
extern int execv(const char*, char* const*);
extern int waitpid(int, int*, int);
extern void _exit(int);
extern int snprintf(char*, unsigned long, const char*, ...);
extern void* dlopen(const char* path, int mode);
extern void* dlsym(void* image, const char* name);

extern int SLSMainConnectionID(void);
extern int SLSSetLoginwindowConnection(int connection);
extern int SLSSetLoginName(int connection, const char* user);
extern int SLPSGetFrontProcess(u32 serial[2]);
extern int SLPSSetFrontProcess(const u32 serial[2]);
extern int SLSGetConnectionPSN(int connection, u32 serial[2]);
extern int SLSGetWindowList(int connection, int owner, int capacity, int* list, int* count);
extern int SLSGetWindowLevel(int connection, int window, int* level);
extern int SLSGetWindowOwner(int connection, int window, int* owner);
extern void SLSPersistenceWillLaunchASNsWithCompletionHandler(int connection, const void* applications,
                                                              void (^done)(void), double timeout);

extern void load_launchd_jobs_at_loginwindow_prompt(int flags, ...);
extern int create_and_switch_to_per_session_launchd(const char* login, int flags, ...);

// WindowServer's pre-login marker (section __CGPreLoginApp,__cgpreloginapp).
__attribute__((used, section("__CGPreLoginApp,__cgpreloginapp"))) static const char kPreLoginApp[8] =
    "cider";

static int fail(const char* what) {
  dprintf(2, "cider-session: %s: %s\n", what, strerror(*__error()));
  // launchd restarts the job at once; do not spin.
  sleep(10);
  return 1;
}

// Brings the Finder to the front. WindowServer has no front application at
// login, so the first agent that asks (TextInputMenuAgent) would take the place
// and the Finder would have neither menu bar nor active window. The Finder owns
// the desktop-icon window, which has its own window level.
static int bring_finder_to_front(void) {
  int cid = SLSMainConnectionID();
  int list[64];
  int count = 0;
  if (SLSGetWindowList(cid, 0, 64, list, &count)) return 0;
  for (int i = 0; i < count && i < 64; ++i) {
    int level = 0;
    int owner = 0;
    u32 serial[2] = {0, 0};
    if (SLSGetWindowLevel(cid, list[i], &level) || level != kDesktopIconLevel) continue;
    if (SLSGetWindowOwner(cid, list[i], &owner) || SLSGetConnectionPSN(owner, serial)) continue;
    int error = SLPSSetFrontProcess(serial);
    dprintf(2, "cider-session: the Finder (%#x-%#x) goes to the front (error %d)\n", serial[0],
            serial[1], error);
    return 1;
  }
  return 0;
}

// Opens the user's login keychain (SecKeychainLogin of Security.framework):
// creates it if absent, makes it the default and unlocks it. fwprep gives the
// session user the same password as its name.
static void open_login_keychain(const char* user) {
  void* security = dlopen("/System/Library/Frameworks/Security.framework/Versions/A/Security", 1);
  int (*login)(u32 name_length, const char* name, u32 password_length, const void* password) =
      security ? dlsym(security, "SecKeychainLogin") : 0;
  u32 length = 0;
  while (user[length]) ++length;
  int error = login ? login(length, user, length, user) : -1;
  if (error)
    dprintf(2, "cider-session: the login keychain did not open (error %d)\n", error);
  else
    dprintf(2, "cider-session: the login keychain is open\n");
}

// Asks launchd to start one desktop agent of the user's login.
static void kickstart(u32 uid, const char* label) {
  char target[160];
  snprintf(target, sizeof target, "gui/%u/%s", uid, label);
  int pid = fork();
  if (pid == 0) {
    char* const args[] = {"launchctl", "kickstart", target, (char*)0};
    execv("/bin/launchctl", args);
    _exit(127);
  }
  int status = 0;
  if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0)
    dprintf(2, "cider-session: launchd did not start %s (status %#x)\n", target, status);
}

int main(int argc, char** argv) {
  // launchd runs the loginwindow job with "console" and the session user.
  const char* user = argc > 2 ? argv[2] : "darwin";
  struct passwd* pw = getpwnam(user);
  if (!pw) {
    dprintf(2, "cider-session: no user %s\n", user);
    sleep(10);
    return 1;
  }
  u32 uid = pw->pw_uid;

  struct audit_info info = {0};
  info.auid = uid;
  info.mask_success = 0xffffffffu;
  info.mask_failure = 0xffffffffu;
  info.term_type = kAuditIPv4;
  info.asid = kAssignAsid;
  info.flags = kSessionGraphics | kSessionTTY | kSessionConsole | kSessionAuthenticated;
  if (setaudit_addr(&info, sizeof info) != 0) return fail("setaudit_addr");

  load_launchd_jobs_at_loginwindow_prompt(0, (void*)0);

  // launchd takes the login's user from the caller.
  if (seteuid(uid) != 0) return fail("seteuid");
  int pid = create_and_switch_to_per_session_launchd(user, 0, (void*)0);
  if (seteuid(0) != 0) return fail("seteuid back");
  if (pid < 0) {
    dprintf(2, "cider-session: launchd did not make the login of %s\n", user);
    sleep(10);
    return 1;
  }
  dprintf(2, "cider-session: the session of %s (uid %u) is open\n", user, uid);

  int error = SLSSetLoginwindowConnection(SLSMainConnectionID());
  if (error)
    dprintf(2, "cider-session: the window server did not take the session (error %d)\n", error);
  error = SLSSetLoginName(SLSMainConnectionID(), user);
  if (error)
    dprintf(2, "cider-session: the window server did not take the login name (error %d)\n", error);

  // Application check-in as the user root: WindowServer takes the
  // LaunchServices session of its session from this check-in (it accepts it
  // only from a program named loginwindow).
  error = -1;
  void* services = dlopen(
      "/System/Library/Frameworks/ApplicationServices.framework/Frameworks/HIServices.framework/"
      "Versions/A/HIServices",
      1);
  int (*check_in)(const void* info, u32 serial[2]) =
      services ? dlsym(services, "_RegisterApplication") : 0;
  u32 serial[2] = {0, 0};
  if (check_in) error = check_in(0, serial);
  if (error)
    dprintf(2, "cider-session: the application check-in failed (error %d)\n", error);
  else
    dprintf(2, "cider-session: checked in as application %#x-%#x\n", serial[0], serial[1]);

  // From here on the real and effective user IDs are the user's.
  if (setreuid(uid, 0) != 0 || seteuid(uid) != 0) return fail("setreuid");
  SLSPersistenceWillLaunchASNsWithCompletionHandler(SLSMainConnectionID(), 0, ^{}, 10.0);
  open_login_keychain(user);

  static const char* const kDesktopAgents[] = {"com.apple.Dock.agent", "com.apple.Finder",
                                               "com.apple.wallpaper.agent"};
  for (unsigned i = 0; i < sizeof kDesktopAgents / sizeof kDesktopAgents[0]; ++i)
    kickstart(uid, kDesktopAgents[i]);

  int waited = 0;
  for (; waited < kAgentKickstartAttempts && !bring_finder_to_front(); ++waited) sleep(1);

  // Stay as the session's owner; launchd restarts the job if it ends.
  for (;;) pause();
}
