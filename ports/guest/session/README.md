# `ports/guest/session` — `cider-session`

Opens a graphical user session in an Intel macOS guest root in place of Apple's
`loginwindow`, whose x86_64 slice is stored encrypted (`SG_PROTECTED_VERSION_1`).
Cider itself now decrypts protected segments through `ports/dsmos`; this
session program remains an open-source replacement for the session job when
the prepared root is wired to use it.

Reference: the sequence and private-interface usage follow the logic of
`m1ga/apfelkern` (`guest/session/session.c`, `tools/fwprep/intel_session.go`,
GPL-3.0); this is an independent Cider implementation of the part the desktop
needs (clipboard and network bridging are not included).

## Files

| File | Role |
|---|---|
| `session.c` | The session program. launchd runs it as the `com.apple.loginwindow` job with `console <user>`: audit session, launchd gui/UID switch, `SLSSetLoginwindowConnection`/`SLSSetLoginName`, `_RegisterApplication` check-in as `loginwindow`, persistence release, keychain login, `launchctl kickstart` of Dock/Finder/wallpaper, Finder to front, stays resident. Carries the `__CGPreLoginApp,__cgpreloginapp` section. |
| `libSystem.tbd`, `SkyLight.tbd` | Hand-written link stubs (no Apple SDK). |
| `entitlements.plist` | `com.apple.private.SkyLight.loginwindow`, `com.apple.private.tcc.allow` (ListenEvent, PostEvent, ScreenCapture) and `com.apple.private.screencapturekit.noprompt` — WindowServer accepts the login program by the first, and without the TCC grants the program blocks in TCC.framework's XPC before `SLSSetLoginwindowConnection`. |
| `sign_entitlements.py` | Rewrites the linker's ad hoc signature to embed the entitlements (XML + DER). |
| `build-session.sh` | Builds with `clang --target=x86_64-apple-macos11.0 -ffreestanding -nostdinc -fblocks` and `ld64.lld -arch x86_64 -platform_version macos 11.0 11.0 -adhoc_codesign`, then signs entitlements. No SDK, no Apple tools. Output goes to `${TMPDIR:-/tmp}/cider-session-build` by default. |
| `check_session.py` | Pure-Python validation: x86_64 MH_EXECUTE, the `__CGPreLoginApp,__cgpreloginapp` section, the entitlement in the signature. |
| `validate_b2.cpp` | Validates the binary through Cider's own B2 parser (`parse_dynamic_macho`). |
| `test-session.sh` | Builds, runs both checks, prints `ALL PASS`. |

## Usage

```sh
ports/guest/session/test-session.sh
# produces /tmp/cider-session-build/cider-session
```

Installing it is the job of `tools/fwprep` prepare-session: it copies the
program into the private session as `/Library/Application Support/Cider/loginwindow`
(the file name `loginwindow` is required — WindowServer accepts the
LaunchServices session check-in only from a program with that name) and points
the `com.apple.loginwindow` job at it (`ProgramArguments = [path, console, user]`)
in both job representations.
